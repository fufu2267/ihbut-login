//! `netsh wlan` 的调用与文本解析。
//!
//! 这里是**兜底**路径：原生 WLAN 接口可用时根本不走进程。所以每一条命令都必须
//! 带预算——开机初期实测光"创建 netsh 进程"就要 2.4 秒，一次调用能吃掉半份巡查
//! 预算，等不起第二次。
//!
//! 进程创建和回收都不可取消（`CreateProcess` / `WaitForSingleObject` 没有超时
//! 参数），所以两段都放在独立线程里等，超时就放弃；迟到的子进程由工作线程负责
//! 终止，绝不能把调用方无限期拖住。

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// 单条命令的预算上限。调用方的截止时间更紧时以调用方为准。
pub(super) const NETSH_TIMEOUT: Duration = Duration::from_secs(5);
/// 进程状态轮询间隔。
const PROCESS_POLL: Duration = Duration::from_millis(5);
/// 单路输出最多保留的字节数。
pub(super) const MAX_OUTPUT: usize = 1024 * 1024;
/// 终止并回收子进程的宽限时间。超出就不再等：预算已经用完，再等只会继续拖长巡查。
const CLEANUP_GRACE: Duration = Duration::from_millis(500);
/// 超过这个耗时才展开分段明细。扫描卡顿时它一定会超线，正常调用不受影响。
pub(super) const SLOW_COMMAND_MS: u128 = 1000;

/// 两路同时排空；达到保留上限后继续读取，避免子进程因管道满而阻塞。
fn drain_output(mut reader: impl Read, sender: mpsc::Sender<Option<Vec<u8>>>) {
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let keep = n.min(MAX_OUTPUT.saturating_sub(bytes.len()));
                bytes.extend_from_slice(&buf[..keep]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = sender.send(None);
                return;
            }
        }
    }
    let _ = sender.send(Some(bytes));
}

/// 一次外部命令的失败原因。
///
/// 只用于日志和"要不要重试"的判断：调用方拿到错误后按"没结果"处理，
/// 但必须区分"命令根本没跑起来"和"命令跑完了没扫到"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CmdError {
    /// 超过命令预算仍未结束（含启动阶段就超预算）
    Timeout,
    /// 进程起不来（被拦截、路径不可用等）
    Spawn,
    /// 进程结束但退出码非 0
    Exit(i32),
    /// 读输出或取退出状态失败
    Read,
}

impl CmdError {
    pub(super) fn describe(self) -> String {
        match self {
            // 预算由 CmdTrace 提供：它可能被巡查总预算压得更小。
            // 这里不再写死"上限 5s"，否则日志会出现"上限 5s、实际 5991ms"的自相矛盾。
            CmdError::Timeout => "命令超时".to_string(),
            CmdError::Spawn => "无法启动命令".to_string(),
            CmdError::Exit(code) => format!("命令退出码 {}", code),
            CmdError::Read => "读取命令输出失败".to_string(),
        }
    }
}

/// 子进程的收尾结果。
///
/// 以前只有"成功/失败"两种，回收超时会被记成成功，日志里看不出"预算 5 秒、
/// 实际 6 秒"的差额来自哪里。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ChildEnd {
    /// 已确认退出
    Done,
    /// 宽限期内没等到退出，句柄已放弃
    Abandoned,
    /// 查询退出状态出错
    Failed(String),
}

impl ChildEnd {
    fn describe(&self) -> String {
        match self {
            ChildEnd::Done => "成功".to_string(),
            ChildEnd::Abandoned => "未等到退出（已放弃）".to_string(),
            ChildEnd::Failed(e) => format!("失败（{}）", e),
        }
    }
}

/// 一次外部命令的分段耗时，只用于日志。
///
/// 开机第一次无线查询反复超时，光有"超时"两个字分不清卡在进程启动、命令执行
/// 还是输出收集，所以把每个阶段都记下来，下一次日志就能直接定位。
#[derive(Debug, Clone, Default)]
pub(super) struct CmdTrace {
    /// 调用时真正可用的预算（调用方 deadline 与 NETSH_TIMEOUT 取较小值）
    pub(super) budget_ms: u128,
    /// 从调用到进程创建完成的耗时；放弃等待时为已经花掉的时间
    pub(super) spawn_ms: u128,
    /// 进程创建本身没在预算内完成，已放弃等待
    pub(super) spawn_abandoned: bool,
    /// 子进程 PID；没起来时为 None
    pub(super) pid: Option<u32>,
    /// 首次观察到进程退出的耗时
    pub(super) exit_ms: Option<u128>,
    /// 两路输出都读完的耗时
    pub(super) drained_ms: Option<u128>,
    /// 超时判定时进程是否已经结束
    pub(super) exited: bool,
    /// 超时判定时两路输出是否都已读完
    pub(super) fully_read: bool,
    /// 超时后终止进程的耗时与结果
    pub(super) kill: Option<(u128, ChildEnd)>,
    /// 回收进程的耗时与结果
    pub(super) reap: Option<(u128, ChildEnd)>,
}

impl CmdTrace {
    /// 超时到底卡在哪一段。
    pub(super) fn stage(&self) -> &'static str {
        match (self.exited, self.fully_read) {
            (false, false) => "进程未结束、输出未读完",
            (false, true) => "进程未结束、输出已读完",
            (true, false) => "进程已结束、输出未读完",
            (true, true) => "进程已结束、输出已读完",
        }
    }

    /// 分段耗时明细，只在慢调用或失败时展开，避免正常调用也刷长文本。
    pub(super) fn detail(&self) -> String {
        if self.spawn_abandoned {
            return format!(
                "进程创建调用 {}ms 仍未返回（已放弃等待，迟到进程由工作线程终止）",
                self.spawn_ms
            );
        }
        // 这里的每个数字都是"距本次调用开始"的偏移，不是各阶段各自的耗时，
        // 不能相加。`spawn_ms` 只覆盖 CreateProcess 这一次调用本身。
        let mut parts = vec![format!("进程创建调用 {}ms", self.spawn_ms)];
        if let Some(pid) = self.pid {
            parts.push(format!("pid {}", pid));
        }
        parts.push(match self.exit_ms {
            Some(ms) => format!("退出 {}ms", ms),
            None => "退出 未观察到".to_string(),
        });
        parts.push(match self.drained_ms {
            Some(ms) => format!("输出读完 {}ms", ms),
            None => "输出未读完".to_string(),
        });
        if let Some((ms, end)) = &self.kill {
            parts.push(format!("终止 {}ms {}", ms, end.describe()));
        }
        if let Some((ms, end)) = &self.reap {
            parts.push(format!("回收 {}ms {}", ms, end.describe()));
        }
        parts.join("，")
    }
}

/// 进程创建失败的两种情形：起不来，或者到点还没起来。
enum SpawnFailure {
    Failed,
    Timeout,
}

/// 在预算内创建进程。
///
/// `CreateProcess` 自身不可取消，所以交给工作线程执行；调用方超时后立即返回，
/// 迟到的子进程由工作线程终止（`send` 失败就等于"调用方已经不等了"）。
fn spawn_bounded(mut command: Command, deadline: Instant) -> (Result<Child, SpawnFailure>, u128) {
    let started = Instant::now();
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::Builder::new()
        .name("netsh-spawn".into())
        .spawn(move || match command.spawn() {
            Ok(child) => {
                if let Err(err) = tx.send(Ok(child)) {
                    // 调用方已经不等人了：迟到的进程必须自己收拾
                    if let Ok(mut child) = err.0 {
                        let _ = child.kill();
                        reap_bounded(&mut child, CLEANUP_GRACE);
                    }
                }
            }
            Err(_) => {
                let _ = tx.send(Err(()));
            }
        });
    if worker.is_err() {
        return (Err(SpawnFailure::Failed), started.elapsed().as_millis());
    }
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(child)) => (Ok(child), started.elapsed().as_millis()),
        Ok(Err(())) => (Err(SpawnFailure::Failed), started.elapsed().as_millis()),
        Err(_) => {
            // 与 send 有竞态：消息可能刚好在超时后进队列。交给一个短期回收者，
            // 否则这个 Child 会被直接丢弃，留下没人管的 netsh 进程。
            if let Ok(handle) = std::thread::Builder::new()
                .name("netsh-late".into())
                .spawn(move || {
                    if let Ok(Ok(mut child)) = rx.recv_timeout(CLEANUP_GRACE) {
                        let _ = child.kill();
                        reap_bounded(&mut child, CLEANUP_GRACE);
                    }
                })
            {
                drop(handle);
            }
            (Err(SpawnFailure::Timeout), started.elapsed().as_millis())
        }
    }
}

/// 在宽限期内确认进程退出。
///
/// 不用 `Child::wait()`：它在 Windows 上是无限等待，网卡驱动或安全软件一卡就把
/// "5 秒预算"拖成 6 秒以上（实测回收阶段 604ms）。
fn reap_bounded(child: &mut Child, grace: Duration) -> (u128, ChildEnd) {
    let started = Instant::now();
    let deadline = started + grace;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return (started.elapsed().as_millis(), ChildEnd::Done),
            Ok(None) => {}
            Err(e) => return (started.elapsed().as_millis(), ChildEnd::Failed(e.to_string())),
        }
        if Instant::now() >= deadline {
            return (started.elapsed().as_millis(), ChildEnd::Abandoned);
        }
        std::thread::sleep(PROCESS_POLL.min(deadline.saturating_duration_since(Instant::now())));
    }
}

/// 执行一次命令并按预算收尾。
///
/// 硬上限 = 命令预算 + 回收宽限：超时后最多再多花 `CLEANUP_GRACE` 就返回。
pub(super) fn command_output_traced(
    mut command: Command,
    deadline: Instant,
) -> (Result<Vec<u8>, CmdError>, CmdTrace) {
    let started = Instant::now();
    let mut trace = CmdTrace {
        budget_ms: deadline.saturating_duration_since(started).as_millis(),
        ..CmdTrace::default()
    };
    if Instant::now() >= deadline {
        return (Err(CmdError::Timeout), trace);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let (spawned, spawn_ms) = spawn_bounded(command, deadline);
    trace.spawn_ms = spawn_ms;
    let mut child = match spawned {
        Ok(child) => child,
        Err(SpawnFailure::Failed) => return (Err(CmdError::Spawn), trace),
        Err(SpawnFailure::Timeout) => {
            trace.spawn_abandoned = true;
            return (Err(CmdError::Timeout), trace);
        }
    };
    trace.pid = Some(child.id());
    let (stdout_tx, stdout_rx) = mpsc::channel();
    let (stderr_tx, stderr_rx) = mpsc::channel();
    let stdout = child.stdout.take().expect("stdout 已配置为管道");
    let stderr = child.stderr.take().expect("stderr 已配置为管道");
    // 不无期限 join：继承管道的后代进程也可能让 EOF 永远不出现。
    let stdout_thread = std::thread::Builder::new()
        .name("wifi-stdout".into())
        .spawn(move || drain_output(stdout, stdout_tx));
    let stderr_thread = std::thread::Builder::new()
        .name("wifi-stderr".into())
        .spawn(move || drain_output(stderr, stderr_tx));
    let result = (|| {
        if stdout_thread.is_err() || stderr_thread.is_err() {
            return Err(CmdError::Read);
        }
        let mut stdout = None;
        let mut stderr = None;
        loop {
            if stdout.is_some() && stderr.is_some() && trace.drained_ms.is_none() {
                trace.drained_ms = Some(started.elapsed().as_millis());
                trace.fully_read = true;
            }
            if Instant::now() >= deadline {
                // try_wait 很便宜，用它区分"命令还在跑"和"命令已结束、只是输出没收完"。
                // 这两件事的后续处理完全不同，混在一起查不出开机第一次为什么慢。
                trace.exited = matches!(child.try_wait(), Ok(Some(_)));
                trace.fully_read = stdout.is_some() && stderr.is_some();
                return Err(CmdError::Timeout);
            }
            if stdout.is_none() {
                if let Ok(bytes) = stdout_rx.try_recv() {
                    stdout = Some(bytes.ok_or(CmdError::Read)?);
                }
            }
            if stderr.is_none() {
                if let Ok(bytes) = stderr_rx.try_recv() {
                    stderr = Some(bytes.ok_or(CmdError::Read)?);
                }
            }
            if let Some(status) = child.try_wait().map_err(|_| CmdError::Read)? {
                trace.exited = true;
                if trace.exit_ms.is_none() {
                    trace.exit_ms = Some(started.elapsed().as_millis());
                }
                if !status.success() {
                    return Err(CmdError::Exit(status.code().unwrap_or(-1)));
                }
                if stdout.is_some() && stderr.is_some() {
                    if trace.drained_ms.is_none() {
                        trace.drained_ms = Some(started.elapsed().as_millis());
                    }
                    trace.fully_read = true;
                    return Ok(stdout.take().unwrap_or_default());
                }
            }
            std::thread::sleep(
                PROCESS_POLL.min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    })();
    // try_wait 出错、读取失败和超时也必须终止并回收直接子进程。
    if result.is_err() {
        let kill_started = Instant::now();
        let kill_err = child.kill().err();
        trace.kill = Some((
            kill_started.elapsed().as_millis(),
            match kill_err {
                Some(e) => ChildEnd::Failed(e.to_string()),
                None => ChildEnd::Done,
            },
        ));
    }
    let (reap_ms, end) = reap_bounded(&mut child, CLEANUP_GRACE);
    trace.reap = Some((reap_ms, end));
    (result, trace)
}

/// CREATE_NO_WINDOW：GUI 进程里调 netsh 不弹黑框
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 执行一次 `netsh`，并把子命令、实际预算和总耗时写进日志。
///
/// 子命令必须写全：`show interfaces`、`show networks`、`show profiles` 都算
/// "无线查询"，只写"扫描"就分不清到底是哪一条慢，之前的排查正是卡在这里。
pub(super) fn run(args: &[&str], deadline: Instant) -> (Result<String, CmdError>, CmdTrace) {
    use std::os::windows::process::CommandExt;
    let started = Instant::now();
    let effective = deadline.min(started + NETSH_TIMEOUT);
    let program = match crate::system_tool("netsh.exe") {
        Ok(path) => path,
        Err(e) => {
            crate::logx::error("WIFI", &e);
            return (Err(CmdError::Spawn), CmdTrace::default());
        }
    };
    let mut command = Command::new(program);
    command.args(args).creation_flags(CREATE_NO_WINDOW);
    let (result, trace) = command_output_traced(command, effective);
    let ms = started.elapsed().as_millis();
    let head = format!(
        "netsh {}：本次调用总耗时 {}ms（命令预算 {}ms",
        args.join(" "),
        ms,
        trace.budget_ms
    );
    if result.is_err() || ms >= SLOW_COMMAND_MS {
        crate::logx::write("WIFI", &format!("{}，{}）", head, trace.detail()));
    } else {
        crate::logx::write("WIFI", &format!("{}）", head));
    }
    (
        result.map(|bytes| String::from_utf8_lossy(&bytes).to_string()),
        trace,
    )
}

/// 只关心成败、不需要分段耗时的调用入口（目前只有测试在用）。
#[cfg(test)]
pub(super) fn command_output(command: Command, deadline: Instant) -> Result<Vec<u8>, CmdError> {
    command_output_traced(command, deadline).0
}

/// 扫描当前可见的 SSID 列表。
///
/// 第二个返回值是命令失败原因：**空列表既可能是"附近真没有"，也可能是命令
/// 超时或失败**，调用方必须能区分，否则会把超时误读成"没扫到"。
pub(super) fn scan(deadline: Instant) -> (Vec<String>, Option<CmdError>, CmdTrace) {
    let (result, trace) = run(&["wlan", "show", "networks"], deadline);
    match result {
        Ok(text) => (parse_visible_ssids(&text), None, trace),
        Err(e) => (Vec::new(), Some(e), trace),
    }
}

/// 解析 `netsh wlan show interfaces` 的当前 SSID。
///
/// 判据是「有没有 SSID 这一行」，而不是去匹配「已连接」三个字 ——
/// 后者是中文标签，且断连时该行整条消失，前者天然跨语言可靠。
pub(super) fn parse_current_ssid(text: &str) -> Option<String> {
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        // 注意 `AP BSSID` 也含 "SSID"，必须整键比较
        if key.trim().eq_ignore_ascii_case("SSID") {
            let v = value.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// 只取 `SSID 1 : xxx` 这种编号行，避开 `BSSID` 之类的干扰。
pub(super) fn parse_visible_ssids(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix("SSID ") else {
            continue;
        };
        let Some((idx, name)) = rest.split_once(':') else {
            continue;
        };
        if idx.trim().parse::<u32>().is_err() {
            continue;
        }
        let name = name.trim();
        if !name.is_empty() {
            out.push(name.to_string());
        }
    }
    out
}

/// `show profiles` 里的配置名。
///
/// 不解析固定标签（"所有用户配置文件" 会随系统语言变化），只按"冒号右侧"取值，
/// 再用 SSID 精确匹配——其它行（接口名称等）自然被排除。
fn parse_profile_names(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect()
}

/// 系统里是否存有该 SSID 的配置文件。开放网络也需要一次保存才能自动连。
pub(super) fn parse_profile_exists(text: &str, ssid: &str) -> bool {
    parse_profile_names(text).iter().any(|n| n.eq_ignore_ascii_case(ssid))
}
