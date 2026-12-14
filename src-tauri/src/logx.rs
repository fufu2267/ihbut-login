//! 结构化日志
//!
//! 目标：一次登录的全过程能被完整还原，直接拿日志文件就能定位问题。
//!
//! 格式：`[2026-11-12 18:20:01.123] [STAGE] message`
//!
//! 阶段划分（按执行顺序）：
//! - `START`   启动、参数、环境
//! - `CONFIG`  读到的配置摘要
//! - `PROBE`   探针请求与响应
//! - `SESSION` 从 302 解析出的接入参数
//! - `PAGEINFO` 服务端配置、公钥
//! - `RSA`     加密细节
//! - `LOGIN`   登录请求与响应
//! - `VERIFY`  轮询复核
//! - `DONE`    最终结果与耗时
//! - `ERROR`   任何异常

use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, Sender, SyncSender, TrySendError};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

static START: OnceLock<Instant> = OnceLock::new();
static ENABLED: AtomicBool = AtomicBool::new(true);

/// 常开的日志句柄。
///
/// 原来每写一行都 `open` + `write` + `close`。空闲时一次约 1~3ms 还算能忍，
/// 但开机瞬间系统正处在服务启动 + 杀毒扫描的风暴里，实测同一段代码每行要
/// 40~150ms。一次开机自启写 40 行，累计就是 1~2 秒——比所有网络请求加起来的
/// 波动还大。句柄常开后每行只剩一次 `WriteFile`。
///
/// 缓存 `File` 而不是 `BufWriter`：界面每 30 秒会读一次日志文件，缓冲没落盘
/// 就会看到"日志不更新"。直接写内核页缓存，进程崩溃也不丢已写内容。
static LOG_FILE: OnceLock<Mutex<Option<File>>> = OnceLock::new();

/// 写日志的排队上限。一次开机最多几十行，留这么大是为了"写线程被卡住时
/// 主线程也不阻塞"；真填满了就退回同步写，宁可慢也不丢。
const QUEUE_CAP: usize = 4096;

/// 日志保留上限（行）。界面读取与磁盘保留共用这一个值。
///
/// 2000 行约等于 44 次登录、2 天；更早的记录由用户主动另存日志文件保留。
/// 裁掉的是最旧的行，最新一次登录始终完整保留。
pub const MAX_LINES: usize = 2000;

enum Cmd {
    Line(String),
    /// 清空：必须排队，否则队列里还没落盘的旧行会在清空之后又冒出来
    Clear(Sender<()>),
    /// 落盘同步点：进程退出前用它把队列排空
    Flush(Sender<()>),
    /// 裁剪：排在所有已提交日志之后，保证本次登录的行已经落盘
    Trim(Sender<()>),
}

static TX: OnceLock<Option<SyncSender<Cmd>>> = OnceLock::new();

/// 取写线程的发送端；第一次调用时把写线程拉起来。
///
/// 为什么要有这个线程：2026-11-22 20:12 的冷启动日志里，`客户端构造 0ms`、
/// `pageInfo 往返 4ms`、`解析 0ms`，但日志行之间出现 355 / 396 / 881ms 的空档，
/// 且全部紧跟在"刚写完一行"之后——时间花在 `WriteFile` 和那把日志锁上，
/// 不在网络。让主线程只做 `try_send`，这些停顿就与认证路径无关了。
fn sender() -> Option<&'static SyncSender<Cmd>> {
    TX.get_or_init(|| {
        let (tx, rx) = sync_channel::<Cmd>(QUEUE_CAP);
        match std::thread::Builder::new()
            .name("logx-writer".to_string())
            .spawn(move || writer_loop(rx))
        {
            Ok(_) => Some(tx),
            // 建不出线程就退回同步写，日志不能因为一个优化而消失
            Err(_) => None,
        }
    })
    .as_ref()
}

fn writer_loop(rx: Receiver<Cmd>) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::Line(line) => write_line(&line),
            Cmd::Clear(ack) => {
                clear_now();
                let _ = ack.send(());
            }
            Cmd::Flush(ack) => {
                let _ = ack.send(());
            }
            Cmd::Trim(ack) => {
                trim_now();
                let _ = ack.send(());
            }
        }
    }
}

thread_local! {
    // 心跳轮询只静默当前线程，避免重复状态日志淹没认证过程。
    static QUIET: Cell<bool> = const { Cell::new(false) };
}

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

pub fn init() {
    START.get_or_init(Instant::now);
}

/// 测试里关掉，避免并发写同一个文件
#[cfg(test)]
#[allow(dead_code)]
pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

/// 日志路径只解析一次。
///
/// 原来每写一行都要读 `LOCALAPPDATA` 再 `create_dir_all` 一次：开机自启写四十行
/// 就是四十次多余的文件系统调用，而这条路径是固定的、不会中途变化。
fn log_path() -> Option<&'static Path> {
    static PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
    PATH.get_or_init(|| {
        let base = std::env::var("LOCALAPPDATA").ok()?;
        let dir = PathBuf::from(base).join("iHBUT-Login");
        fs::create_dir_all(&dir).ok()?;
        Some(dir.join("app.log"))
    })
    .as_deref()
}

fn log_file() -> &'static Mutex<Option<File>> {
    LOG_FILE.get_or_init(|| Mutex::new(None))
}

fn open_append(path: &Path) -> Option<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .ok()
}

/// 关掉缓存句柄。删除、改名之前必须先调，否则 Windows 上会留下一个
/// 指向"已经不在路径上"的文件的句柄，之后的日志全写进虚空。
///
/// **只在测试里单独使用**：生产代码清空日志时必须在持锁状态下手动置空，
/// 再调这个函数会二次锁同一把 `std::sync::Mutex`（不可重入），进程直接卡死。
#[cfg(test)]
fn release_handle() {
    let mut slot = log_file().lock().unwrap_or_else(|e| e.into_inner());
    *slot = None;
}

/// 只做文件层面的改名。
///
/// **调用方必须已经持有日志槽位并把句柄置空。** `write` 就是在持锁状态下调它：
/// 如果这里再 `release_handle`（第二次锁同一把 `std::sync::Mutex`），进程会在
/// 日志涨到 2MB 的那一刻永久卡死——std 的 Mutex 不可重入。
fn rename_log(path: &Path) {
    let old = path.with_extension("log.1");
    let _ = fs::remove_file(&old);
    let _ = fs::rename(path, &old);
}

/// 仅静默当前线程，退出作用域（包括 panic）时恢复原值。
#[must_use]
pub struct QuietGuard {
    previous: bool,
    // 守卫必须留在创建它的线程上。
    _thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Drop for QuietGuard {
    fn drop(&mut self) {
        QUIET.with(|quiet| quiet.set(self.previous));
    }
}

/// 静默期：期间 `trace!` 不写日志，但 `write` / `error` 照常。
pub fn quiet_guard() -> QuietGuard {
    QuietGuard {
        previous: QUIET.with(|quiet| quiet.replace(true)),
        _thread_bound: std::marker::PhantomData,
    }
}

pub fn is_quiet() -> bool {
    QUIET.with(Cell::get)
}

pub fn write(stage: &str, message: &str) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    // cargo test 跑的是测试用例，它们会往用户的真实 app.log 里写测试数据，
    // 排查线上问题时会被这些假日志带偏（比如测试里故意传空 SSID）
    if cfg!(test) {
        return;
    }

    let line = format!(
        "[{}] [{:<7}] {}\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f"),
        stage,
        sanitize(message)
    );

    // 入队即返回。发送端只在写线程建不出来时为空，那时退回同步写。
    match sender() {
        Some(tx) => match tx.try_send(Cmd::Line(line)) {
            Ok(()) => {}
            // 队列满说明写线程被卡住了。这时不能丢日志，同步写一次。
            Err(TrySendError::Full(Cmd::Line(line))) => write_line(&line),
            Err(TrySendError::Disconnected(Cmd::Line(line))) => write_line(&line),
            Err(_) => {}
        },
        None => write_line(&line),
    }
}

/// 在日志写完之后裁剪，保留最后 [`MAX_LINES`] 行。
///
/// 与旧实现的区别：不在进程启动、首行日志之前裁，而是把裁剪命令排在
/// 已提交的日志之后。这样本次登录产生的所有行都先落盘，再从最旧的行开始删，
/// 最新的一次登录永远完整保留。
///
/// 命令由写线程执行，调用方只等一个带超时的回执；写线程不可用时直接裁剪。
pub fn trim_to_limit(timeout: Duration) {
    if cfg!(test) {
        return;
    }
    let Some(tx) = sender() else {
        trim_now();
        return;
    };
    let (ack_tx, ack_rx) = std::sync::mpsc::channel();
    let deadline = Instant::now() + timeout;
    let mut cmd = Cmd::Trim(ack_tx);
    loop {
        match tx.try_send(cmd) {
            Ok(()) => break,
            Err(TrySendError::Full(returned)) => {
                cmd = returned;
                if Instant::now() >= deadline {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(TrySendError::Disconnected(_)) => {
                trim_now();
                return;
            }
        }
    }
    let _ = ack_rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
}

/// 排队裁剪但不等待完成。用于 GUI 手动登录：日志已经排在裁剪之前，
/// 但登录结果不必等文件重写完成。
pub fn trim_async() {
    if cfg!(test) {
        return;
    }
    let Some(tx) = sender() else {
        trim_now();
        return;
    };
    let (ack_tx, _ack_rx) = std::sync::mpsc::channel();
    match tx.try_send(Cmd::Trim(ack_tx)) {
        Ok(()) => {}
        Err(TrySendError::Disconnected(_)) => trim_now(),
        // 队列满说明写线程正忙；跳过这次，进程退出前还会再裁一次。
        Err(TrySendError::Full(_)) => {}
    }
}

/// 真正执行裁剪。只在写线程或写线程不可用时调用，避免与日志写入并发。
fn trim_now() {
    if cfg!(test) {
        return;
    }
    let Some(path) = log_path() else { return };
    let Some(_guard) = TrimGuard::acquire() else { return };
    trim_log_file(path, MAX_LINES);
}

struct TrimGuard(windows_sys::Win32::Foundation::HANDLE);

impl TrimGuard {
    /// 多进程（GUI、--auto、--check）同时启动时只让一个执行裁剪。
    fn acquire() -> Option<Self> {
        use windows_sys::Win32::Foundation::{GetLastError, SetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let name: Vec<u16> = "Local\\iHBUT-Login-logtrim\0".encode_utf16().collect();
        // 先清零，避免同线程残留的 183 让本次新建被误判为“别人正在裁剪”
        // SAFETY: SetLastError 只写当前线程错误码，无指针参数。
        unsafe { SetLastError(0) };
        // SAFETY: name 以 NUL 结尾且在本栈帧存活到调用结束；安全属性与名称均为有效指针或空；句柄由 TrimGuard 持有。
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return None;
        }
        // SAFETY: GetLastError 无指针参数，只读当前线程错误码。
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // SAFETY: handle 是刚打开/创建的句柄，已存在分支只关闭一次（不交给 TrimGuard）。
            unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
            return None;
        }
        Some(Self(handle))
    }
}

impl Drop for TrimGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 是 TrimGuard 自持的互斥量句柄，Drop 中只关闭一次。
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

/// 就地把日志重写为最后 `max_lines` 行。
///
/// 文件超过 8MB 时只读取尾部窗口：此时无法确认前面还有多少行，
/// 窗口内不足 `max_lines` 就放弃裁剪，宁可多留也不误删。
fn trim_log_file(path: &Path, max_lines: usize) {
    const SCAN_LIMIT: u64 = 8 * 1024 * 1024;

    let Ok(meta) = fs::metadata(path) else { return };
    let len = meta.len();
    if len == 0 {
        return;
    }
    let Ok(mut f) = File::open(path) else { return };
    let start = len.saturating_sub(SCAN_LIMIT);
    if start > 0 && f.seek(SeekFrom::Start(start)).is_err() {
        return;
    }
    let mut buf = Vec::with_capacity((len - start) as usize);
    if f.read_to_end(&mut buf).is_err() {
        return;
    }
    let offset = keep_from(&buf, max_lines);
    if offset == 0 {
        return;
    }
    let keep = &buf[offset..];
    let Ok(mut out) = OpenOptions::new().write(true).truncate(true).open(path) else {
        return;
    };
    if out.write_all(keep).is_ok() {
        let _ = out.flush();
    }
}

/// 返回“最后 `max_lines` 行”在缓冲区里的起始字节位置。
///
/// 按字节向前数换行符，不会把多字节汉字切坏；`0` 表示全部保留。
fn keep_from(buf: &[u8], max_lines: usize) -> usize {
    if max_lines == 0 {
        return buf.len();
    }
    let mut i = buf.len();
    if i > 0 && buf[i - 1] == b'\n' {
        i -= 1;
    }
    let mut seen = 0usize;
    while i > 0 {
        i -= 1;
        if buf[i] == b'\n' {
            seen += 1;
            if seen == max_lines {
                return i + 1;
            }
        }
    }
    0
}

/// 单行落盘的尝试次数。
///
/// 旧实现只重开一次句柄，第二次写不进去就静默丢弃。开机瞬间杀软扫描、
/// 搜索索引器都可能短暂占用日志文件，实测因此丢过 `STATUS wait` 这种
/// 整轮只出现一次的行——事后完全无法还原当时的判据。
///
/// 现在多给几次机会，每次间隔 [`WRITE_RETRY_GAP`]。这段跑在写线程里，
/// 不占登录路径；即使全部失败，代价也只是 3 毫秒。
const WRITE_ATTEMPTS: usize = 4;

/// 重试间隔。1ms 只是把 "同一微秒内的竞争" 错开，不是等杀软扫完——
/// 真被占用几秒时日志重要性远低于登录本身。
const WRITE_RETRY_GAP: Duration = Duration::from_millis(1);

/// 真正落盘。只在写线程里调用（或队列不可用时的兜底）。
fn write_line(line: &str) {
    let Some(path) = log_path() else { return };

    let mut slot = log_file().lock().unwrap_or_else(|e| e.into_inner());
    write_line_with(&mut slot, path, line);
}

/// 落盘主体，句柄从 `slot` 取、失败就丢掉重开。
///
/// 抽出来是为了能对着临时文件测：`log_path()` 是进程级单例，
/// 测试没法把它指到别处。
fn write_line_with(slot: &mut Option<File>, path: &Path, line: &str) {
    for attempt in 0..WRITE_ATTEMPTS {
        if slot.is_none() {
            *slot = open_append(path);
        }
        if let Some(file) = slot.as_mut() {
            // 大小直接从句柄取，不用按路径再 stat 一次
            let too_big = file
                .metadata()
                .map(|m| m.len() >= MAX_LOG_BYTES)
                .unwrap_or(false);
            if !too_big && file.write_all(line.as_bytes()).is_ok() {
                return;
            }
            *slot = None;
            if too_big {
                // 已持锁、句柄已置空，这里只能做纯文件操作
                rename_log(path);
            }
        }
        if attempt + 1 < WRITE_ATTEMPTS {
            std::thread::sleep(WRITE_RETRY_GAP);
        }
    }
}

/// 等队列排空，最多等 `timeout`。进程退出前调用，避免最后一行（通常是结果行）丢在队列里。
pub fn flush(timeout: Duration) {
    let Some(tx) = sender() else { return };
    let (ack_tx, ack_rx) = std::sync::mpsc::channel();
    let deadline = Instant::now() + timeout;
    let mut cmd = Cmd::Flush(ack_tx);
    loop {
        match tx.try_send(cmd) {
            Ok(()) => break,
            Err(TrySendError::Full(returned)) => {
                cmd = returned;
                if Instant::now() >= deadline { return; }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(TrySendError::Disconnected(_)) => return,
        }
    }
    let _ = ack_rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
}

pub fn error(stage: &str, message: &str) {
    write(&format!("{}!", stage), message);
}

/// 协议层用：只在开关打开时格式化，避免测试里无谓开销
pub fn trace(stage: &str, args: std::fmt::Arguments) {
    // 静默期直接丢弃，连字符串格式化都省掉
    if is_quiet() {
        return;
    }
    if ENABLED.load(Ordering::Relaxed) {
        write(stage, &args.to_string());
    }
}

#[macro_export]
macro_rules! trace {
    ($stage:expr, $($arg:tt)*) => {
        $crate::logx::trace($stage, format_args!($($arg)*))
    };
}

/// 给界面显示的日志路径
pub fn path_display() -> String {
    log_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(不可用)".to_string())
}

pub fn read_tail(max_lines: usize) -> Vec<String> {
    match log_path() {
        Some(p) => read_tail_from(p, max_lines),
        None => Vec::new(),
    }
}

/// 只从文件尾部读，按需扩大窗口。
///
/// 日志上限 2MB，而心跳每 30 秒就要调一次 `build_state` → `read_tail`，
/// 没必要每次都整读一遍再 split 成上千个 String。
fn read_tail_from(path: &std::path::Path, max_lines: usize) -> Vec<String> {
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut f) = fs::File::open(path) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len == 0 || max_lines == 0 {
        return Vec::new();
    }

    let mut want: u64 = 128 * 1024;
    loop {
        let start = len.saturating_sub(want);
        if f.seek(SeekFrom::Start(start)).is_err() {
            return Vec::new();
        }
        let mut buf: Vec<u8> = Vec::with_capacity((len - start) as usize);
        if f.read_to_end(&mut buf).is_err() {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&buf);
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        // 从文件中间开始时，第一行可能是被截断的半行，直接丢掉
        if start > 0 && !lines.is_empty() {
            lines.remove(0);
        }
        if lines.len() >= max_lines || start == 0 || want >= len {
            if lines.len() > max_lines {
                lines = lines.split_off(lines.len() - max_lines);
            }
            return lines;
        }
        want = want.saturating_mul(2);
    }
}

/// 清空日志。
///
/// 关句柄和删文件必须**在同一把锁里**完成：先 `release_handle()` 再删除的话，
/// 中间任何一条日志（另一个线程、心跳、甚至本条"日志已清空"）都会重新打开
/// 句柄，Windows 上就会出现"删不掉"或者"之后的日志写进已删除的文件"。
/// 轮转文件 `app.log.1` 也要一并删掉，否则上一个会话的内容还在。
pub fn clear() {
    // 必须排队等写线程处理完，否则两件事会出错：正在写的那一行可能落在新文件里，
    // 或者清空之后队列里的旧行又被写回来。
    if let Some(tx) = sender() {
        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut cmd = Cmd::Clear(ack_tx);
        loop {
            match tx.try_send(cmd) {
                Ok(()) => {
                    let _ = ack_rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
                    return;
                }
                Err(TrySendError::Full(returned)) => {
                    cmd = returned;
                    if Instant::now() >= deadline { return; }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(TrySendError::Disconnected(_)) => break,
            }
        }
    }
    clear_now();
}

fn clear_now() {
    let Some(path) = log_path() else { return };
    let mut slot = log_file().lock().unwrap_or_else(|e| e.into_inner());
    *slot = None;
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(path.with_extension("log.1"));
}

/// 日志内容原样保留。
///
/// 曾经在这里遮蔽 MAC 地址，结果把 `wlanparameter=00-00-00-00-00-00`
/// （占位全零，正是登录失败的根因）也一并遮成了 `**-**-...`，
/// 导致排查时完全看不见真实值。日志只落在本机，
/// 密码从不写入，MAC 没必要遮。
fn sanitize(s: &str) -> String {
    s.to_string()
}

pub fn elapsed_ms() -> u128 {
    START.get().map(|s| s.elapsed().as_millis()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_guard_is_nested_and_thread_local() {
        assert!(!is_quiet());
        {
            let _outer = quiet_guard();
            assert!(is_quiet());
            {
                let _inner = quiet_guard();
                assert!(is_quiet());
            }
            assert!(is_quiet());
            std::thread::spawn(|| {
                assert!(!is_quiet());
                let _guard = quiet_guard();
                assert!(is_quiet());
            }).join().unwrap();
            assert!(is_quiet());
        }
        assert!(!is_quiet());
    }

    #[test]
    fn quiet_guard_restores_after_panic() {
        let result = std::panic::catch_unwind(|| {
            let _guard = quiet_guard();
            assert!(is_quiet());
            panic!("测试静默守卫恢复");
        });
        assert!(result.is_err());
        assert!(!is_quiet());
    }

    #[test]
    fn mac_is_kept_visible() {
        // 必须原样保留：全零 MAC 和真 MAC 在日志里要能区分开
        let line = "wlanparameter=02-00-00-00-00-01&x=1";
        assert_eq!(sanitize(line), line);
        let zero = "wlanparameter=00-00-00-00-00-00";
        assert_eq!(sanitize(zero), zero);
    }

    #[test]
    fn keeps_other_text() {
        assert_eq!(sanitize("result=success userIp=10.0.0.101"), "result=success userIp=10.0.0.101");
    }

    fn temp_log(name: &str, content: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("ihbut-test-{}-{}.log", name, std::process::id()));
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn read_tail_returns_last_lines() {
        let content: String = (1..=2000).map(|i| format!("line {}\n", i)).collect();
        let p = temp_log("tail", &content);
        let got = read_tail_from(&p, 500);
        assert_eq!(got.len(), 500);
        assert_eq!(got.last().unwrap(), "line 2000");
        assert_eq!(got.first().unwrap(), "line 1501");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn read_tail_handles_short_file() {
        let p = temp_log("short", "a\nb\nc\n");
        assert_eq!(read_tail_from(&p, 500), vec!["a", "b", "c"]);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn read_tail_survives_multibyte_cut() {
        // 每行都带中文，确保从字节中间截断时不会 panic、也不会留下乱码行首
        let content: String = (1..=3000)
            .map(|i| format!("[阶段] 第 {} 行中文日志内容，用来撑大文件\n", i))
            .collect();
        let p = temp_log("cjk", &content);
        let got = read_tail_from(&p, 100);
        assert_eq!(got.len(), 100);
        assert!(got.last().unwrap().contains("第 3000 行"));
        assert!(got.iter().all(|l| l.starts_with("[阶段]")));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn keep_from_returns_start_of_last_lines() {
        assert_eq!(keep_from(b"a\nb\nc\n", 2), 2, "保留 b、c");
        assert_eq!(keep_from(b"a\nb\nc\n", 1), 4, "保留 c");
        assert_eq!(keep_from(b"a\nb\nc\n", 3), 0, "恰好等于上限时不裁");
        assert_eq!(keep_from(b"a\nb\nc", 1), 4, "末行没有换行也要保留");
        assert_eq!(keep_from(b"", 10), 0);
        assert_eq!(keep_from(b"a\nb\n", 0), 4, "上限 0 表示全部丢弃");
    }

    #[test]
    fn keep_from_never_splits_utf8_lines() {
        let text = "第一行\n第二行\n第三行\n";
        let offset = keep_from(text.as_bytes(), 2);
        assert_eq!(&text[offset..], "第二行\n第三行\n");
        assert!(text.is_char_boundary(offset));
    }

    #[test]
    fn trim_keeps_newest_lines_after_login() {
        // 模拟“2000 行 + 本次登录新增 10 行”：裁完应保留最后 2000 行，
        // 最新 10 行原样保留，被删的是最旧的 10 行。
        let content: String = (1..=2010).map(|i| format!("line {}\n", i)).collect();
        let p = temp_log("trim-newest", &content);
        trim_log_file(&p, 2000);
        let text = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2000);
        assert_eq!(lines.first().copied(), Some("line 11"));
        assert_eq!(lines.last().copied(), Some("line 2010"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn append_after_trim_lands_at_new_eof() {
        // 生产路径里 LOG_FILE 句柄是常开的，裁剪会在句柄未关闭时重写文件。
        // 这里锁住 Windows 追加语义：裁剪后再写，必须接在最后一行之后，
        // 不能回到旧偏移留下空洞。
        let content: String = (1..=2010).map(|i| format!("line {}\n", i)).collect();
        let p = temp_log("trim-append", &content);
        let mut f = open_append(&p).expect("能打开");
        trim_log_file(&p, 2000);
        f.write_all(b"after-trim\n").unwrap();
        drop(f);

        let text = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2001);
        assert_eq!(lines.first().copied(), Some("line 11"));
        assert_eq!(lines.last().copied(), Some("after-trim"));
        assert!(!text.contains('\0'), "裁剪后的追加不能留下空洞");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn write_line_creates_file_and_appends() {
        // 生产路径靠 `log_path()`，测试只能自己给句柄和路径；这里锁住
        // 「首行建文件、次行接在后面」这条最基本的契约。
        let p = std::env::temp_dir().join(format!("ihbut-write-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let mut slot = None;
        write_line_with(&mut slot, &p, "first\n");
        write_line_with(&mut slot, &p, "second\n");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "first\nsecond\n");
        drop(slot);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn write_line_rotates_at_size_limit() {
        // 超过 2MB 时先改名再写新文件：不能把这一行追加到旧文件末尾，
        // 那样上限就永远拦不住体积。
        let p = std::env::temp_dir().join(format!("ihbut-rotate-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("log.1"));
        std::fs::write(&p, vec![b'x'; MAX_LOG_BYTES as usize]).unwrap();
        let mut slot = None;
        write_line_with(&mut slot, &p, "after-rotate\n");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "after-rotate\n");
        assert_eq!(
            std::fs::metadata(p.with_extension("log.1")).unwrap().len(),
            MAX_LOG_BYTES
        );
        drop(slot);
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("log.1"));
    }

    #[test]
    fn write_line_failure_never_panics() {
        // 目录不存在时写不进去，重试完必须安静返回：日志失败绝不能
        // 把异常抛给调用方（调用方是写线程，panic 会让后续日志全丢）。
        let p = std::env::temp_dir()
            .join("ihbut-missing-dir")
            .join(format!("{}.log", std::process::id()));
        let mut slot = None;
        write_line_with(&mut slot, &p, "x\n");
        assert!(slot.is_none());
    }

    #[test]
    fn rotate_while_holding_the_slot_does_not_deadlock() {
        // 回归用例：旧实现在 `write` 持锁时调用 `rotate`，而 `rotate` 又去
        // `release_handle` 拿同一把 Mutex —— 日志到 2MB 那一刻整个进程卡死。
        // 这里原样模拟那条路径：守卫没释放就改名。
        let p = temp_log("rotate", "old\n");
        {
            let mut slot = log_file().lock().unwrap();
            *slot = Some(open_append(&p).expect("能打开"));
            // write 的溢出分支：先置空句柄，再改名（守卫仍然活着）
            *slot = None;
            rename_log(&p);
        }
        assert!(!p.exists(), "原文件应已改名");
        assert!(p.with_extension("log.1").exists(), "应留下 app.log.1");

        // 轮转后再写，应该落到新的 app.log 上
        let mut f = open_append(&p).expect("应能重开");
        f.write_all(b"after-rotate\n").unwrap();
        drop(f);
        let text = std::fs::read_to_string(&p).unwrap_or_default();
        assert!(text.contains("after-rotate"), "轮转后应写入新文件，实际：{text:?}");

        release_handle();
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("log.1"));
    }
}
