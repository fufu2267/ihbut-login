//! 开机自启：优先用「登录时触发」的计划任务，失败则回退到 HKCU\...\Run。
//!
//! 为什么要换：Run 键由 Explorer 在 shell 初始化之后逐个处理，前面几个自启项
//! （壁纸引擎、Electron 应用等）没起来就轮不到我们。实测从登录到本程序被拉起
//! 要 40~65 秒。计划任务的登录触发器由任务计划服务直接拉起，不排在 Explorer
//! 那条队列里。
//!
//! 安全上没有让步：任务以当前用户身份、`InteractiveToken` 运行，只在用户登录后
//! 触发，所以用户配置单元已加载，DPAPI 用户作用域的凭据照常可解。没有改成机器
//! 作用域，也没有提前到登录前。
//!
//! 需要 `schtasks.exe`（系统自带）。创建失败（例如被策略限制）时自动退回 Run 键，
//! 不会让自启功能凭空消失。

use std::path::{Path, PathBuf};

use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::RegKey;

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "iHBUT Login";
const TASK_NAME: &str = "iHBUT Login";
/// GUI 进程里调控制台程序不弹黑框
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 计划任务里给进程的优先级。
///
/// 任务计划服务默认给 7（低于正常）。开机的头半分钟 CPU 被服务启动、杀毒扫描
/// 抢得很凶，低于正常意味着我们要排在那几十个进程后面。改回 4（正常）后至少
/// 跟它们同权；实测收益在 0~0.5 秒量级，属于"顺手一起改"，不是主要贡献。
const TASK_PRIORITY: u32 = 4;

/// 无线**已连上**（WLAN-AutoConfig 8001）。
///
/// 这一刻关联和 DHCP 都完成了，没必要再等：延迟 1 秒就去做认证。
const TRIGGER_WLAN_UP: &str = r#"&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-WLAN-AutoConfig/Operational"&gt;&lt;Select Path="Microsoft-Windows-WLAN-AutoConfig/Operational"&gt;*[System[(EventID=8001)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;"#;

/// 无线**已断开**（WLAN-AutoConfig 8003）。
///
/// 断开后先给 Windows 自己重连的机会，别和系统抢；5 秒后才轮到我们。
const TRIGGER_WLAN_DOWN: &str = r#"&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-WLAN-AutoConfig/Operational"&gt;&lt;Select Path="Microsoft-Windows-WLAN-AutoConfig/Operational"&gt;*[System[(EventID=8003)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;"#;

/// 从睡眠唤醒：Kernel-Power 107。
///
/// 合盖一晚上再打开时，无线往往还是"连着"的状态，但会话早已失效，
/// 没有 8001/8003 事件，只能靠这个触发。
const TRIGGER_RESUME: &str = r#"&lt;QueryList&gt;&lt;Query Id="0" Path="System"&gt;&lt;Select Path="System"&gt;*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=107)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;"#;

fn command_for(exe: &std::path::Path) -> String {
    format!("\"{}\" --check", exe.display())
}

// ---------------------------------------------------------------------------
// 计划任务
// ---------------------------------------------------------------------------

fn run_hidden(program: &str, args: &[&str]) -> Result<std::process::Output, String> {
    use std::os::windows::process::CommandExt;
    std::process::Command::new(crate::system_tool(&format!("{}.exe", program))?)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("启动 {} 失败：{}", program, e))
}

/// 任务在磁盘上的定义文件。
///
/// `is_enabled()` 每 30 秒（心跳里 `build_state`）就会被调一次，不能每次都起一个
/// `schtasks` 进程去问；直接看文件是否存在，一次 stat 就够。
fn task_file() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(root)
        .join("System32")
        .join("Tasks")
        .join(TASK_NAME)
}

fn task_exists() -> bool {
    task_file().exists()
}

/// 任务文件是 UTF-16LE（可能带 BOM），手动解码，不引依赖。
fn utf16_to_string(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    if units.first() == Some(&0xFEFF) {
        units.remove(0);
    }
    String::from_utf16_lossy(&units)
}

/// 读出任务里配置的 exe。
///
/// 用途是「自愈」：如果任务指向的是旧路径（比如被开发版写成了
/// `target\release`），正式安装版启动时要能发现并改回来。
fn task_exe() -> Option<PathBuf> {
    let bytes = std::fs::read(task_file()).ok()?;
    let text = utf16_to_string(&bytes);
    task_exe_from_xml(&text)
}

fn task_exe_from_xml(text: &str) -> Option<PathBuf> {
    let start = text.find("<Command>")? + "<Command>".len();
    let rest = &text[start..];
    let end = rest.find("</Command>")?;
    let decoded = rest[..end]
        .trim()
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
    let p = decoded.as_str();
    if p.is_empty() {
        None
    } else {
        Some(PathBuf::from(p))
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

/// 检查升级后必须迁移的任务设置；只在启动同步时读取，不增加心跳子进程。
fn task_needs_upgrade(text: &str) -> bool {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    [
        "<LogonType>InteractiveToken</LogonType>".to_string(),
        "<RunLevel>LeastPrivilege</RunLevel>".to_string(),
        "<Arguments>--check</Arguments>".to_string(),
        "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>".to_string(),
        format!("<Priority>{}</Priority>", TASK_PRIORITY),
        // 老版本只有登录触发器：没有事件触发器就说明还没升级
        "<EventTrigger>".to_string(),
    ]
    .iter()
    .any(|part| !compact.contains(part))
        || compact.contains("<Enabled>false</Enabled>")
        || !compact.contains("<LogonTrigger>")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// 任务定义。字段顺序按 Task Scheduler 自己导出的格式写，顺序错了会被拒。
fn task_xml(exe: &Path) -> String {
    let user = format!(
        "{}\\{}",
        std::env::var("USERDOMAIN").unwrap_or_default(),
        std::env::var("USERNAME").unwrap_or_default()
    );
    let user = xml_escape(&user);
    let exe = xml_escape(&exe.display().to_string());
    let priority = TASK_PRIORITY;
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>登录后自动认证校园网（iHBUT Login）</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>{TRIGGER_WLAN_UP}</Subscription>
      <Delay>PT1S</Delay>
    </EventTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>{TRIGGER_WLAN_DOWN}</Subscription>
      <Delay>PT5S</Delay>
    </EventTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>{TRIGGER_RESUME}</Subscription>
      <Delay>PT3S</Delay>
    </EventTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>{priority}</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>--check</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// `schtasks /XML` 要求 UTF-16LE，UTF-8 会被当成乱码拒掉。
fn write_task_xml(xml: &str) -> Result<PathBuf, String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let (path, mut file) = loop {
        let path = std::env::temp_dir().join(format!(
            "ihbut-login-task-{}-{}.xml",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => break (path, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("创建任务模板失败：{}", e)),
        }
    };
    let mut bytes = Vec::with_capacity(xml.len() * 2 + 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]); // BOM
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let result = file.write_all(&bytes);
    drop(file);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&path);
        return Err(format!("写任务模板失败：{}", e));
    }
    Ok(path)
}

fn brief(out: &std::process::Output) -> String {
    let text = String::from_utf8_lossy(&out.stderr);
    let text = text.trim();
    if text.is_empty() {
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    } else {
        text.to_string()
    }
}

fn create_task(exe: &Path) -> Result<(), String> {
    let xml = task_xml(exe);
    let path = write_task_xml(&xml)?;
    let out = run_hidden(
        "schtasks",
        &[
            "/Create",
            "/TN",
            TASK_NAME,
            "/XML",
            &path.to_string_lossy(),
            "/F",
        ],
    );
    let _ = std::fs::remove_file(&path);
    let out = out?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("schtasks /Create 失败：{}", brief(&out)))
    }
}

fn delete_task() -> Result<(), String> {
    if !task_exists() {
        return Ok(());
    }
    let out = run_hidden("schtasks", &["/Delete", "/TN", TASK_NAME, "/F"])?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("schtasks /Delete 失败：{}", brief(&out)))
    }
}

// ---------------------------------------------------------------------------
// 注册表（旧方式，保留作为回退）
// ---------------------------------------------------------------------------

/// 直接写入指定命令行，供测试与恢复使用
fn write_entry(cmd: &str) -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(RUN_KEY)
        .map_err(|e| format!("打开 Run 注册表项失败：{}", e))?;
    key.set_value(VALUE_NAME, &cmd)
        .map_err(|e| format!("写入自启项失败：{}", e))
}

fn remove_run_value() -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = match hkcu.open_subkey_with_flags(RUN_KEY, KEY_WRITE) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("打开 Run 注册表项失败：{}", e)),
    };
    match key.delete_value(VALUE_NAME) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("删除自启动项失败：{}", e)),
    }
}

/// 当前生效的自启方式，仅用于日志——开机日志里要能看出是谁把程序拉起来的。
pub fn mechanism() -> &'static str {
    if task_exists() {
        "计划任务"
    } else if current_entry().is_some() {
        "注册表 Run"
    } else {
        "手动"
    }
}

pub fn is_enabled() -> bool {
    if task_exists() {
        return true;
    }
    let Ok(hkcu) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN_KEY, KEY_READ)
    else {
        return false;
    };
    hkcu.get_value::<String, _>(VALUE_NAME).is_ok()
}

/// 返回实际生效的命令行，方便排查
pub fn enable() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("取程序路径失败：{}", e))?;
    let cmd = command_for(&exe);

    match create_task(&exe) {
        // 不能只信 schtasks 的退出码，还要确认任务文件真的落盘了
        Ok(()) if task_exists() => {
            // 任务确认建好之后才删旧入口，避免中途失败导致两头都没有
            let _ = remove_run_value();
            crate::logx::write(
                "AUTOSTART",
                &format!(
                    "自启方式=计划任务（登录/无线变化/唤醒触发）  {}\n  任务文件={}",
                    cmd,
                    task_file().display()
                ),
            );
            Ok(cmd)
        }
        Ok(()) => {
            crate::logx::write(
                "AUTOSTART",
                "schtasks 返回成功但任务文件不存在，回退注册表 Run",
            );
            write_entry(&cmd)?;
            Ok(cmd)
        }
        Err(e) => {
            crate::logx::write(
                "AUTOSTART",
                &format!("计划任务创建失败，回退注册表 Run：{}", e),
            );
            // 任务已经存在时绝不退回 Run 键：两个入口会在登录时各拉起一次。
            // 这里多半是"重建（改优先级/改路径）失败"，保持原任务即可。
            if task_exists() {
                return Err(format!("计划任务已存在但更新失败：{}", e));
            }
            write_entry(&cmd)?;
            Ok(cmd)
        }
    }
}

pub fn disable() -> Result<(), String> {
    // 两种入口都清一遍：升级过的机器可能两处都有残留
    let mut first_err = None;
    if let Err(e) = delete_task() {
        first_err = Some(e);
    }
    if let Err(e) = remove_run_value() {
        if first_err.is_none() {
            first_err = Some(e);
        }
    }
    match first_err {
        None => Ok(()),
        Some(e) => Err(e),
    }
}

/// 读回注册表里当前注册的命令行
pub fn current_entry() -> Option<String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(RUN_KEY, KEY_READ)
        .ok()?;
    hkcu.get_value::<String, _>(VALUE_NAME).ok()
}

/// 当前进程是否处在「正式安装」形态。
///
/// cargo 的构建产物（`target\debug`、`target\release`）会被反复启动用于调试，
/// 如果它们也去改自启项，用户装好的那一份就会被改到项目目录里；
/// 一旦清理或移动项目，开机自动登录就静默失效。
pub(crate) fn is_installed(exe: &std::path::Path) -> bool {
    let s = exe.to_string_lossy().to_lowercase();
    !(s.contains(r"\target\debug\") || s.contains(r"\target\release\"))
}

/// 从自启项命令行里取出 exe 路径（可能是 `"C:\a b\x.exe" --auto` 或裸路径）
fn entry_exe(entry: &str) -> Option<std::path::PathBuf> {
    let t = entry.trim();
    let p = match t.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(""),
        None => t.split_whitespace().next().unwrap_or(""),
    };
    if p.is_empty() {
        None
    } else {
        Some(std::path::PathBuf::from(p))
    }
}

/// 程序被移动或重装后，把注册表里的路径修正为当前 exe。
///
/// 只在「已启用」状态下动作，不会擅自开启。
/// 改写条件收得很紧，避免开发调试把用户的自启项带偏（见 `is_installed`）。
/// 自动模式下的任务迁移。
///
/// 老版本的任务只有「登录时触发」，用户又几乎不开界面，`sync_with_config`
/// 平时根本轮不到执行；这里让巡查进程每天补检查一次，升级后不会一直用旧任务。
pub fn ensure_task_schema() {
    let Ok(dir) = crate::config::local_dir() else {
        return;
    };
    let stamp = dir.join("task-schema");
    let now = crate::unix_now();
    if let Ok(text) = std::fs::read_to_string(&stamp) {
        if now.saturating_sub(text.trim().parse::<u64>().unwrap_or(0)) < 24 * 3600 {
            return;
        }
    }

    sync_with_config();

    // 只在"整份模板都已是新版"时盖章。
    //
    // 以前只检查 XML 里有没有 `<EventTrigger>`：老任务本来就可能带着一个事件触发器，
    // 但只要参数、执行时限或路径还是旧的，重建失败也会被记成"升级成功"，
    // 之后 24 小时不再重试，事件触发就这么一直缺着。
    let upgraded = std::fs::read(task_file())
        .map(|bytes| !task_needs_upgrade(&utf16_to_string(&bytes)))
        .unwrap_or(false);
    // 还要确认任务指向当前这份程序：路径不对时事件会拉起旧位置的 exe（或根本拉不起来）。
    let points_to_us = std::env::current_exe()
        .ok()
        .and_then(|exe| task_exe().map(|p| same_path(&p, &exe)))
        .unwrap_or(false);
    if upgraded && points_to_us {
        let _ = std::fs::write(&stamp, now.to_string());
    } else {
        crate::logx::write(
            "AUTOSTART",
            &format!(
                "计划任务尚未是最新模板（模板={}，路径={}），下次启动再试",
                upgraded, points_to_us
            ),
        );
    }
}

pub fn sync_with_config() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    if !is_installed(&exe) {
        return;
    }
    let want = match crate::config::try_load_config() {
        Ok(cfg) => cfg.auto_start,
        Err(e) => {
            crate::logx::error("AUTOSTART", &format!("配置不可读，保留现有自启项：{}", e));
            return;
        }
    };

    // 配置说「不要自启」，两种入口却还留着（多半是上次 disable 失败），
    // 就补删一次。否则用户明明关了，下次开机它还是会自己起来。
    if !want {
        if task_exists() || current_entry().is_some() {
            match disable() {
                Ok(()) => crate::logx::write("AUTOSTART", "配置已关闭自启，清理残留项"),
                Err(e) => crate::logx::error("AUTOSTART", &format!("清理自启项失败：{}", e)),
            }
        }
        return;
    }

    // 已经在用计划任务
    if task_exists() {
        let points_to_us = task_exe().map(|p| same_path(&p, &exe)).unwrap_or(false);

        // 指向别处（被开发版写成 target\release，或程序换了安装位置）→ 改回来。
        // 只在「当前是安装版」时动手，避免 cargo 调试把正式任务带偏。
        if !points_to_us && is_installed(&exe) {
            // 必须在 enable() 之前取旧路径：重建之后 task_exe() 读到的已经是新值
            let old = task_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            match enable() {
                Ok(_) => crate::logx::write(
                    "AUTOSTART",
                    &format!("计划任务路径已修正\n  旧: {}\n  新: {}", old, exe.display()),
                ),
                Err(e) => crate::logx::error("AUTOSTART", &format!("修正计划任务失败：{}", e)),
            }
            return;
        }

        // 旧任务也必须升级交互令牌、参数及运行时限，不能只检查优先级。
        let needs_upgrade = std::fs::read(task_file())
            .map(|bytes| task_needs_upgrade(&utf16_to_string(&bytes)))
            .unwrap_or(true);
        if needs_upgrade {
            match enable() {
                Ok(_) => crate::logx::write(
                    "AUTOSTART",
                    &format!("计划任务优先级已调整为 {}", TASK_PRIORITY),
                ),
                Err(e) => {
                    crate::logx::error("AUTOSTART", &format!("升级任务定义失败：{}", e));
                    return;
                }
            }
        }

        // 注册表里若还有旧项就清掉，避免两个入口同时拉起
        if current_entry().is_some() {
            match remove_run_value() {
                Ok(()) => crate::logx::write("AUTOSTART", "已使用计划任务，移除多余的注册表自启项"),
                Err(e) => {
                    crate::logx::error("AUTOSTART", &format!("清理旧注册表自启项失败：{}", e))
                }
            }
        }
        return;
    }

    let entry = current_entry();
    let same_path = entry
        .as_deref()
        .and_then(entry_exe)
        .map(|p| same_path(&p, &exe))
        .unwrap_or(false);

    match entry {
        // 路径已经正确（典型场景：从 0.5.2 升级上来）→ 迁移成计划任务
        Some(_) if same_path => match enable() {
            Ok(_) => crate::logx::write("AUTOSTART", "自启方式已从注册表迁移到计划任务"),
            Err(e) => crate::logx::error("AUTOSTART", &format!("迁移到计划任务失败：{}", e)),
        },
        // 已存在但路径不同：只有「当前是安装版」或「旧目标已不存在」才改写
        Some(entry) => {
            let stale = entry_exe(&entry).map(|p| !p.exists()).unwrap_or(true);
            if is_installed(&exe) || stale {
                match enable() {
                    Ok(cmd) => crate::logx::write(
                        "AUTOSTART",
                        &format!("自启项已改写\n  旧: {}\n  新: {}", entry, cmd),
                    ),
                    Err(e) => crate::logx::error("AUTOSTART", &format!("改写自启项失败：{}", e)),
                }
            }
        }
        // 两处都没有，但配置要求自启（卸载重装、注册表被清）
        None => {
            // enable() 内部已经写了「自启方式=…」，这里只报失败，避免重复两行
            if let Err(e) = enable() {
                crate::logx::error("AUTOSTART", &format!("创建自启项失败：{}", e));
            }
        }
    }
}

pub fn set_enabled(enabled: bool) -> Result<(), String> {
    if enabled {
        enable().map(|_| ())
    } else {
        disable()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_builds_are_not_installed() {
        // 这两个路径下的 exe 是 cargo 产物，不该去改用户的自启项
        assert!(!is_installed(std::path::Path::new(
            r"<repo>\src-tauri\target\release\ihbut-login.exe"
        )));
        assert!(!is_installed(std::path::Path::new(
            r"D:\work\proj\target\debug\ihbut-login.exe"
        )));
    }

    #[test]
    fn installed_copies_are_installed() {
        assert!(is_installed(std::path::Path::new(
            r"<repo>\AppData\Local\iHBUT Login\ihbut-login.exe"
        )));
        assert!(is_installed(std::path::Path::new(
            r"D:\Apps\iHBUT\ihbut-login.exe"
        )));
    }

    #[test]
    fn parse_entry_path() {
        assert_eq!(
            entry_exe(r#""C:\Program Files\iHBUT\x.exe" --auto"#),
            Some(std::path::PathBuf::from(r"C:\Program Files\iHBUT\x.exe"))
        );
        assert_eq!(
            entry_exe(r#"C:\x.exe --auto"#),
            Some(std::path::PathBuf::from(r"C:\x.exe"))
        );
        assert_eq!(entry_exe("   "), None);
    }

    #[test]
    fn command_contains_exe_and_silent() {
        let cmd = command_for(std::path::Path::new(r"C:\a b\ihbut-login.exe"));
        assert!(cmd.contains("--check"), "{}", cmd);
        assert!(cmd.starts_with('"'));
    }

    #[test]
    fn run_command_roundtrip_without_registry() {
        let exe = Path::new(r"C:\fake\ihbut-test.exe");
        assert_eq!(entry_exe(&command_for(exe)).as_deref(), Some(exe));
    }

    #[test]
    fn upgrade_checks_session_arguments_and_lifetime() {
        let xml = task_xml(Path::new(r"C:\Apps\a&b\x.exe"));
        assert!(!task_needs_upgrade(&xml));
        assert_eq!(
            task_exe_from_xml(&xml),
            Some(PathBuf::from(r"C:\Apps\a&b\x.exe"))
        );
        for (old, bad) in [
            ("InteractiveToken", "S4U"),
            ("LeastPrivilege", "HighestAvailable"),
            ("PT0S", "PT10M"),
            ("<Priority>4", "<Priority>7"),
            ("<Arguments>--check", "<Arguments>--other"),
            ("<Enabled>true", "<Enabled>false"),
        ] {
            assert!(task_needs_upgrade(&xml.replace(old, bad)), "{}", bad);
        }
    }

    #[test]
    fn task_templates_are_unique_and_utf16() {
        let xml = task_xml(Path::new(r"C:\中文\x.exe"));
        let a = write_task_xml(&xml).unwrap();
        let b = write_task_xml(&xml).unwrap();
        assert_ne!(a, b);
        let bytes = std::fs::read(&a).unwrap();
        std::fs::remove_file(a).unwrap();
        std::fs::remove_file(b).unwrap();
        assert_eq!(utf16_to_string(&bytes), xml);
    }

    #[test]
    fn task_xml_has_required_parts() {
        let xml = task_xml(std::path::Path::new(r"C:\Program Files\iHBUT\x.exe"));
        assert!(xml.contains("<LogonTrigger>"), "必须是登录触发");
        assert!(
            xml.contains("<LogonType>InteractiveToken</LogonType>"),
            "必须是交互式令牌，才能解开用户作用域的 DPAPI"
        );
        assert!(xml.contains("<Arguments>--check</Arguments>"));
        assert!(xml.contains(r"C:\Program Files\iHBUT\x.exe"));
        // 登录前触发会拿不到用户主密钥，属于降低安全，绝不接受
        assert!(!xml.contains("BootTrigger"));
        assert!(!xml.contains("HighestAvailable"));
    }

    #[test]
    fn task_xml_watches_events_without_polling() {
        let xml = task_xml(std::path::Path::new(r"C:\x\x.exe"));
        assert_eq!(
            xml.matches("<EventTrigger>").count(),
            3,
            "连上 / 断开 / 唤醒"
        );
        assert!(xml.contains("WLAN-AutoConfig"), "必须监听无线关联/断开");
        assert!(xml.contains("EventID=8001"), "{}", xml);
        assert!(xml.contains("EventID=8003"), "{}", xml);
        assert!(xml.contains("Kernel-Power"), "必须监听睡眠唤醒");
        // 连上后不用等，断开后要让系统先自己试一次
        assert!(xml.contains("<Delay>PT1S</Delay>"), "8001 必须尽快");
        assert!(xml.contains("<Delay>PT5S</Delay>"), "8003 要给系统让路");
        assert!(xml.contains("<Delay>PT3S</Delay>"), "唤醒留出协议栈恢复时间");
        // 只靠事件：定时轮询会和用户自己连网的选择打架，也白耗进程
        assert!(!xml.contains("<TimeTrigger>"), "不保留定时轮询");
        assert!(xml.contains("<StartWhenAvailable>true</StartWhenAvailable>"));
        // 事件订阅是转义后的 XML，不能被当成字面标签写进去
        assert!(xml.contains("&lt;QueryList&gt;"));
        assert!(!xml.contains("<QueryList><Query"));
    }

    #[test]
    fn old_logon_only_task_needs_upgrade() {
        let old = r#"<Task><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Settings><StartWhenAvailable>false</StartWhenAvailable></Settings><Actions><Exec><Arguments>--auto</Arguments></Exec></Actions></Task>"#;
        assert!(task_needs_upgrade(old), "只有登录触发的旧任务必须重建");
        assert!(
            !task_needs_upgrade(&task_xml(Path::new(r"C:\x\x.exe"))),
            "新模板不应被判定为需要升级"
        );
    }

    #[test]
    fn task_file_is_under_system_tasks() {
        let p = task_file().display().to_string().to_lowercase();
        assert!(p.ends_with(r"\system32\tasks\ihbut login"), "{}", p);
    }

    #[test]
    fn task_xml_uses_normal_priority() {
        // 任务计划服务默认给 7（低于正常），开机竞争期会被排到后面
        let xml = task_xml(std::path::Path::new(r"C:\x\x.exe"));
        assert!(xml.contains("<Priority>4</Priority>"), "{}", xml);
        assert!(!xml.contains("<Priority>7</Priority>"));
    }

    #[test]
    fn xml_escape_handles_ampersand() {
        assert_eq!(xml_escape("a&b<c>"), "a&amp;b&lt;c&gt;");
    }
}
