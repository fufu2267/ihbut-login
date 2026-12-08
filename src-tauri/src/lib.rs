//! iHBUT Login —— 湖北工业大学校园网自动认证客户端
//!
//! 两种运行模式：
//! - **GUI 模式**（双击、无参数）：打开窗口，用于配置和手动操作
//! - **自动模式**（`--auto`，开机自启调用）：无窗口，登录成功后立即退出，不常驻内存
//!
//! # 设计约束（来自实测）
//! - 注销**不会锁账号**，注销后可立即重登（2026-11-12 实测 6 秒 / 19 秒均成功）
//! - login 幂等，可以安全重试；但密码错误时不要连续试
//! - 登录后必须轮询复核，1 秒内查是 `wait`

mod autostart;
mod config;
mod credential;
mod eportal;
mod logx;
mod net;
mod stats;
mod wifi;
mod update_signature;

use eportal::{EportalError, OnlineInfo, Operator, PortalClient, PortalSession, ProbeOutcome};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};

/// 版本号单一来源：`Cargo.toml` 的 `package.version`。
/// `tauri.conf.json` 不再单独声明 version，安装包文件名也跟着 Cargo 走，
/// 升版本只需要改 Cargo.toml 一处。
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 界面一次显示多少行日志。
///
/// 只是"首屏渲染多少"，不是"保留多少"：更早的行仍在 `app.log` 里，
/// 前端点「加载更早」会按 500 行一页往回要，最多 2000 行。
const LOG_VIEW_LINES: usize = 500;

/// Windows toast 的 AUMID，必须与 `tauri.conf.json` 的 `identifier` 一致。
/// 安装器会在开始菜单创建同名快捷方式，系统才认这个身份。
const APP_AUMID: &str = "cn.edu.hbut.login";

/// GUI 进程里调控制台程序不弹黑框
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 通过系统 API 定位工具，不信任 PATH、当前目录或可修改的环境变量。
pub(crate) fn system_tool(name: &str) -> Result<PathBuf, String> {
    use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
    let mut buf = vec![0u16; 32768];
    let len = unsafe {
        if name == "explorer.exe" {
            GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32)
        } else {
            GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32)
        }
    } as usize;
    if len == 0 || len >= buf.len() {
        return Err("无法读取 Windows 系统目录".into());
    }
    let directory = PathBuf::from(String::from_utf16(&buf[..len]).map_err(|e| e.to_string())?);
    if !directory.is_absolute() || !matches!(name, "netsh.exe" | "schtasks.exe" | "getmac.exe" | "explorer.exe" | "msiexec.exe") {
        return Err("系统工具路径无效".into());
    }
    Ok(directory.join(name))
}

// ---------------------------------------------------------------------------
// 前后端数据结构
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OnlineView {
    pub user_id: String,
    pub user_name: String,
    pub user_ip: String,
    pub service: String,
    pub package: String,
    pub group: String,
    pub remain: String,
}

impl From<&OnlineInfo> for OnlineView {
    fn from(i: &OnlineInfo) -> Self {
        Self {
            user_id: i.user_id.clone().unwrap_or_default(),
            user_name: i.user_name.clone().unwrap_or_default(),
            user_ip: i.user_ip.clone().unwrap_or_default(),
            service: i.service.clone().unwrap_or_default(),
            package: i.user_package.clone().unwrap_or_default(),
            group: i.user_group.clone().unwrap_or_default(),
            remain: i.max_leaving_time.clone().unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppState {
    pub version: String,
    pub username: String,
    pub password_saved: bool,
    pub online: bool,
    /// 门户回了 `wait`（会话同步中），既不能算在线也不能算未登录。
    /// 界面据此显示「确认中」，而不是直接报「未登录」。
    pub pending: bool,
    /// 门户 API 是否有响应（不等于已登录）。引导卡用它判断「网络这步」是否完成
    pub reachable: bool,
    pub operator: String,
    pub operator_label: String,
    pub auto_start: bool,
    pub last_message: String,
    pub online_info: Option<OnlineView>,
    pub logs: Vec<String>,
    pub log_path: String,
    /// 刚更新完第一次启动时的版本号，只返回一次，界面拿它提示「已更新到 vX」
    pub just_updated: String,
    /// 上一次程序内更新失败的原因，只返回一次；界面用它告诉用户"还停在旧版"
    pub update_failed: String,
    /// 从通知点进来时置位：界面启动后直接打开更新弹层
    pub open_update: bool,
}

fn login_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn login_throttle() -> &'static Mutex<Option<std::time::Instant>> {
    static T: OnceLock<Mutex<Option<std::time::Instant>>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(None))
}

/// 拿锁时忽略中毒。
///
/// 假如 login 内部某处 panic，Mutex 会进入中毒态：之后每次 `.lock()` 都返回
/// `PoisonError`，用户会在不重启进程的情况下**永久无法登录**。锁里存的是
/// "有没有人正在登录"，panic 后这个值本来就该被丢弃，不是什么需要保护的不变量。
fn lock_ignoring_poison<T>(m: &'static Mutex<T>) -> std::sync::MutexGuard<'static, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 连续点「登录」没有任何好处。
///
/// eportal 的会话按 IP 索引，失败后立刻重试只会把服务端状态搅乱
/// （实测连点 5 次会连续被拒）。真提交认证之间至少隔 4 秒。
const THROTTLE_WINDOW: Duration = Duration::from_secs(4);

/// 节流提示的机器可读前缀：`THROTTLE <剩余秒>\t<文案>`。
///
/// 界面要显示倒计时、到点自动清掉，剩余秒数必须能被解析；但错误通道只有
/// 字符串，只能这样带上。界面剥掉前缀再显示，用户看不到它。
const THROTTLE_TAG: &str = "THROTTLE ";

/// 还要等多少秒才能再提交；`None` 表示现在就能。
fn throttle_left() -> Option<u64> {
    let slot = lock_ignoring_poison(login_throttle());
    let since = (*slot)?;
    let left = THROTTLE_WINDOW.saturating_sub(since.elapsed());
    if left.is_zero() {
        return None;
    }
    // 向上取整：只剩 0.2 秒也要说「1 秒」，不能让界面显示 0 秒却还被拦
    Some(left.as_millis().div_ceil(1000).max(1) as u64)
}

/// 只在真的要发认证请求前打点。
///
/// 「已在线、跳过登录」这类点击一个包都没发出去，不该占掉整个窗口，
/// 否则用户只是想确认一下状态，第二次点也会被拦。
fn throttle_mark() {
    *lock_ignoring_poison(login_throttle()) = Some(std::time::Instant::now());
}

fn throttle_error(left: u64) -> String {
    format!(
        "{}{}\t请等 {} 秒再试。连续快速登录会让服务端会话错乱",
        THROTTLE_TAG, left, left
    )
}

fn build_state(info: Option<&OnlineInfo>, message: &str) -> AppState {
    let cfg = config::load_config();
    AppState {
        version: VERSION.to_string(),
        username: normalize_user(&cfg.user),
        password_saved: config::has_password(),
        online: info.map(|i| i.is_online()).unwrap_or(false),
        pending: info.map(|i| i.is_pending()).unwrap_or(false),
        // online_info 能返回 Ok，哪怕结果是 fail/wait，都说明门户通了
        reachable: info.is_some(),
        operator: cfg.operator.code().to_string(),
        operator_label: cfg.operator.label().to_string(),
        auto_start: autostart::is_enabled(),
        last_message: message.to_string(),
        online_info: info.map(OnlineView::from),
        logs: logx::read_tail(LOG_VIEW_LINES),
        log_path: logx::path_display(),
        just_updated: take_just_updated(),
        update_failed: take_update_failure(),
        open_update: take_open_update(),
    }
}

/// 通知点击后置位，只消费一次
static OPEN_UPDATE: AtomicBool = AtomicBool::new(false);

/// 本次进程是不是被更新提示拉起来的（`--update`）。
///
/// 区分两种来源：开机弹窗拉起的新进程，关掉弹层就该退出；而用户本来开着的
/// 窗口收到通知点击时，关掉弹层不能把人家正在用的界面一起关掉。
static UPDATE_LAUNCH: AtomicBool = AtomicBool::new(false);

#[tauri::command]
fn update_launch() -> bool {
    UPDATE_LAUNCH.load(Ordering::Relaxed)
}

/// 把窗口顶到最前面并闪一下任务栏。
///
/// 开机时窗口很容易被浏览器、启动项盖住，光"显示"不等于"看见"。
/// 这里临时置顶三秒再放开：既能顶到前面，又不会一直压着别的窗口。
#[tauri::command]
fn bring_to_front(window: tauri::WebviewWindow) {
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_always_on_top(true);
    let _ = window.set_focus();
    let _ = window.request_user_attention(Some(tauri::UserAttentionType::Critical));
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        let _ = window.set_always_on_top(false);
    });
}

#[tauri::command]
fn take_open_update() -> bool {
    OPEN_UPDATE.swap(false, Ordering::SeqCst)
}

/// 「刚刚更新完成」标记：更新装完后写文件，主程序启动后读一次、删掉、只上报一次。
fn just_updated_slot() -> &'static Mutex<Option<String>> {
    static SLOT: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn take_just_updated() -> String {
    just_updated_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_default()
}

/// 读取（并清除）上一次更新留下的标记。
///
/// 两种来源：
/// - `update-pending`：新版流程在启动安装程序前写入，用来判断这次更新是否真的装上了；
/// - `updated-to`：旧版助手装完后写入，升级到新流程后仍要兼容一版。
fn read_update_marker() {
    let Ok(dir) = config::local_dir() else { return };

    let pending = dir.join("update-pending");
    if let Ok(text) = std::fs::read_to_string(&pending) {
        let _ = std::fs::remove_file(&pending);
        let want = text.split('\t').next().unwrap_or("").trim().to_string();
        if !want.is_empty() {
            if !pending_is_done(&want, VERSION) {
                // 目标比当前新，说明安装没落地（安装器被打断、失败或被杀软拦下）
                let msg = format!(
                    "上次自动更新到 v{} 未完成，当前仍是 v{}。可稍后重试或手动安装。",
                    want, VERSION
                );
                logx::error("UPDATE", &msg);
                *update_failure_slot()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(msg);
            } else {
                logx::write("UPDATE", &format!("已通过程序内更新升级到 v{}", want));
                *just_updated_slot()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(want);
            }
        }
    }

    let marker = dir.join("updated-to");
    let Ok(text) = std::fs::read_to_string(&marker) else {
        return;
    };
    let _ = std::fs::remove_file(&marker);
    let v = text.trim().to_string();
    if !v.is_empty() {
        logx::write("UPDATE", &format!("已通过程序内更新升级到 v{}", v));
        *just_updated_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(v);
    }
}

/// 更新失败时落盘的记录，主程序启动后读一次。
///
/// 主程序在交给助手之后就已经退出，助手的错误只写进日志的话用户永远看不到——
/// 他看到的只是"程序没了，版本也没变"。这里把失败原因带回到界面上。
fn update_failure_slot() -> &'static Mutex<Option<String>> {
    static SLOT: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn take_update_failure() -> String {
    update_failure_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_default()
}

fn read_update_failure() {
    let Ok(dir) = config::local_dir() else { return };
    let path = dir.join("update-failed");
    let Ok(text) = std::fs::read_to_string(&path) else { return };
    let _ = std::fs::remove_file(&path);
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    let mut parts = text.splitn(3, '\t');
    let code = parts.next().unwrap_or("").trim().to_string();
    let version = parts.next().unwrap_or("").trim().to_string();
    let detail = parts.next().unwrap_or("").trim().to_string();
    let msg = format!(
        "上次自动更新到 v{} 未完成（代码 {}）：{}。当前仍是 v{}，可稍后重试或手动安装。",
        if version.is_empty() { "新版" } else { &version },
        if code.is_empty() { "?" } else { &code },
        if detail.is_empty() { "原因未记录" } else { &detail },
        VERSION
    );
    logx::error("UPDATE", &msg);
    *update_failure_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(msg);
}

/// 门户回 `wait` 后的复查间隔。
///
/// `getOnlineUserInfo` 在会话刚建立、或门户侧还没把 IP 与会话对上时会返回
/// `wait`（用户信息不完整）。实测这不只在登录后出现：开机几小时后打开界面
/// 也可能拿到，再查一次就恢复 `success`。因此这里做**有限**复查：
/// 最多 2 次，累计 3.2 秒，只针对 `wait`；网络错误不重试，避免把"门户不可达"
/// 拖成界面卡顿。
const STATUS_RETRY_DELAYS: [Duration; 2] = [Duration::from_millis(1200), Duration::from_millis(2000)];

/// 查询在线状态。
///
/// `allow_retry` 为 false 时**不等待**：界面首屏要的是"尽快出东西"，
/// 拿到 `wait` 就先显示「确认中」，随后由前端做有限次复查。
/// 原来首屏无条件睡 1.5 秒，等于开窗后先白屏一会儿。
fn query_status(allow_retry: bool) -> AppState {
    let cfg = config::load_config();
    let client = PortalClient::new(&cfg.portal_host, cfg.portal_port);

    let mut info = client.online_info(None).ok();
    let mut retries = 0;

    while allow_retry
        && retries < STATUS_RETRY_DELAYS.len()
        && info.as_ref().map(|i| i.is_pending()).unwrap_or(false)
    {
        let delay = STATUS_RETRY_DELAYS[retries];
        retries += 1;
        // 30 秒心跳命中 wait 时不记账，否则一天能刷出几百条同样的行
        if !logx::is_quiet() {
            logx::write(
                "STATUS",
                &format!("门户返回 wait，{}ms 后第 {} 次复查", delay.as_millis(), retries),
            );
        }
        std::thread::sleep(delay);
        if let Ok(retry) = client.online_info(None) {
            info = Some(retry);
        }
    }

    if retries > 0 && !logx::is_quiet() {
        logx::write(
            "STATUS",
            &format!(
                "复查 {} 次后 result={}",
                retries,
                info.as_ref()
                    .and_then(|i| i.result.as_deref())
                    .unwrap_or("-")
            ),
        );
    }

    match info {
        Some(i) => build_state(Some(&i), status_text(&i)),
        None => build_state(None, "查询失败，请确认已连接 iHBUT"),
    }
}

/// 界面上「状态」那一行的文案。
///
/// `wait` 必须单独说清楚：门户只是还没确认，既不能报「未登录」（用户会以为掉线），
/// 也不能报「当前在线」（没证据）。这条规则单独拎出来，方便测试锁死。
fn status_text(info: &OnlineInfo) -> &'static str {
    if info.is_online() {
        "当前在线"
    } else if info.is_pending() {
        "在线状态暂未确认，稍后自动复查"
    } else {
        "未登录"
    }
}

// ---------------------------------------------------------------------------
// Tauri 命令
// ---------------------------------------------------------------------------

#[tauri::command]
async fn get_app_state() -> AppState {
    tauri::async_runtime::spawn_blocking(get_app_state_blocking)
        .await
        .unwrap_or_else(|e| build_state(None, &format!("读取应用状态失败：{}", e)))
}

fn get_app_state_blocking() -> AppState {
    logx::write("GUI", "读取应用状态");
    // 首屏不等待，让窗口尽快有内容；等到 wait 由前端补一次刷新
    query_status(false)
}

#[tauri::command]
async fn refresh_state() -> AppState {
    tauri::async_runtime::spawn_blocking(refresh_state_blocking)
        .await
        .unwrap_or_else(|e| build_state(None, &format!("刷新状态失败：{}", e)))
}

fn refresh_state_blocking() -> AppState {
    // 30 秒一次的心跳查询不写日志，避免把真正的认证过程刷没
    let _quiet = logx::quiet_guard();
    query_status(true)
}

/// 界面在「确认中」时的有限复查。
///
/// 和 30 秒心跳共用同一条查询逻辑，但**不静默**：只记"开始"和"最终结果"两行。
/// 这样日志能回答"界面到底有没有复查、复查成了没有"，而不会被心跳刷屏。
#[tauri::command]
async fn confirm_pending_state() -> AppState {
    tauri::async_runtime::spawn_blocking(confirm_pending_state_blocking)
        .await
        .unwrap_or_else(|e| build_state(None, &format!("复查状态失败：{}", e)))
}

fn confirm_pending_state_blocking() -> AppState {
    logx::write("STATUS", "界面复查：开始确认在线状态");
    let state = query_status(true);
    logx::write(
        "STATUS",
        &format!(
            "界面复查：结束 online={} pending={} 文案={}",
            state.online, state.pending, state.last_message
        ),
    );
    state
}

/// 学号去掉运营商后缀：`20250000000@cmcc` → `20250000000`。
///
/// 门户返回的 `userId` 不带后缀，而用户的输入可能带（自助服务里就是这么写的）。
pub(crate) fn bare_user_id(s: &str) -> &str {
    s.trim().split('@').next().unwrap_or(s).trim()
}

/// 学号规范化：去空白、去运营商后缀。
///
/// 配置里存的、界面显示的、发给服务端的，必须是同一个值。门户返回的 `userId`
/// 永远不带后缀，任何一处留着 `@cmcc` 都会让「复核」把自己判成失败。
fn normalize_user(s: &str) -> String {
    bare_user_id(s).to_string()
}

/// 从学号后缀识别运营商：`20250000000@cmcc` → 移动。
///
/// 自助服务里学号就是带后缀写的，用户直接粘过来很常见。后缀本身就是运营商标识，
/// 比让用户在下拉框里再选一次可靠——选错运营商正是这个程序最常见的失败原因。
fn operator_from_suffix(s: &str) -> Option<Operator> {
    let (_, suffix) = s.trim().rsplit_once('@')?;
    match suffix.trim().to_ascii_lowercase().as_str() {
        "cmcc" => Some(Operator::Yd),
        "ctcc" => Some(Operator::Dx),
        "cucc" => Some(Operator::Lt),
        _ => None,
    }
}

/// 「已在线」分支该怎么处理输入的凭据。
#[derive(Debug, PartialEq, Eq)]
enum OnlineDecision {
    /// 在线账号与输入一致，可以保存
    Save,
    /// 在线账号与输入不一致，拒绝保存
    Mismatch,
    /// 拿不到在线账号（门户给了空值或 "-"），不保存但也不报错
    Unknown,
}

/// 只比账号，不比密码——服务端已经在线，没有任何接口能验证密码。
fn decide_online(input_user: &str, online_user: &str) -> OnlineDecision {
    let online = online_user.trim();
    if online.is_empty() || online == "-" {
        return OnlineDecision::Unknown;
    }
    if online == bare_user_id(input_user) {
        OnlineDecision::Save
    } else {
        OnlineDecision::Mismatch
    }
}

fn same_saved_user(username: &str, saved_user: &str) -> bool {
    let user = bare_user_id(username);
    !user.is_empty() && user == bare_user_id(saved_user)
}

fn login_operator(
    username: &str,
    operator: Option<&str>,
    saved: Operator,
) -> Result<Operator, String> {
    match operator {
        Some(code) => Operator::from_code(code).ok_or_else(|| "运营商无效，请重新选择".into()),
        None => Ok(operator_from_suffix(username).unwrap_or(saved)),
    }
}

fn settings_operator(username: &str, saved_user: &str, operator: &str) -> Option<Operator> {
    if same_saved_user(username, saved_user) {
        operator_from_suffix(username).or_else(|| Operator::from_code(operator))
    } else {
        None
    }
}

#[tauri::command]
async fn login(
    app: tauri::AppHandle,
    username: String,
    password: String,
    operator: Option<String>,
) -> Result<AppState, String> {
    tauri::async_runtime::spawn_blocking(move || {
        login_blocking(app, username, password, operator)
    })
    .await
    .map_err(|e| format!("登录任务失败：{}", e))?
}

/// 界面「登录」要不要顺手连一次无线。
///
/// 两种情况都要连：
/// 1. `probe` 报「网络尚未就绪」——`local_ip_for()` 为空，网卡压根没有地址；
/// 2. 有地址、但**网卡其实已经断开**。这是最坑的一种：手动断开 Wi-Fi 后，
///    网卡会继续挂着上一个 IP，`local_ip_for()` 照样成功，探测于是跳过
///    "没有地址"的分支，四路探针全部以 `10065` 在几毫秒内失败。用户点多少次
///    「登录」都只是看到一句"网络未就绪"，程序自始至终没去连过 Wi-Fi。
///    2026-11-22 21:32 实测就是这样：注销 → 手动断开 → 连点 13 次登录无效，
///    直到他手动连上 Wi-Fi 才恢复。
///
/// 判定用 `wlan_link()`（原生查询，几毫秒）而不是猜错误文案：只有系统明确说
/// "无线接口全部断开"才动手（多网卡的机器同样成立）。连着别的网络会返回
/// `Connected`，本函数返回 false，绝不去动用户自己选的网络。
fn needs_wifi_repair(probe: &ProbeOutcome, cfg: &config::AppConfig) -> bool {
    if !cfg.wifi_auto || cfg.ssid.trim().is_empty() {
        return false;
    }
    let ProbeOutcome::Unknown(message) = probe else {
        return false;
    };
    unknown_needs_repair(message, || wifi::wlan_link(Duration::from_millis(800)))
}

/// 抽出来只为可测：`link` 是惰性的，第一种情况根本不去查无线状态。
fn unknown_needs_repair(message: &str, link: impl FnOnce() -> wifi::WlanLink) -> bool {
    if message.contains("网络尚未就绪") {
        return true;
    }
    matches!(link(), wifi::WlanLink::Disconnected)
}

/// 界面「登录」发现网卡没有路由时的补救：走与自动巡查完全相同的连接流程。
///
/// 只做一件事——把「一个网络都没连上」补成「连上目标 SSID」。
/// 安全边界全部由 `ensure_connected` 守着：已连着别的网络返回 `OtherNetwork`、
/// 读不到状态返回 `UnknownState`、附近没有目标返回 `NotVisible`，都不动手。
fn repair_wifi_for_login(cfg: &config::AppConfig) -> Result<(), String> {
    let target = cfg.ssid.trim();
    let (outcome, ms) = wifi::ensure_connected(target, &cfg.portal_host, Duration::from_secs(20));
    logx::write(
        "GUI",
        &format!("界面登录：无线连接结果 {:?}（{}ms）", outcome, ms),
    );
    match outcome {
        wifi::WifiOutcome::AlreadyOnTarget | wifi::WifiOutcome::Connected => Ok(()),
        wifi::WifiOutcome::OtherNetwork => Err(format!(
            "当前连着其他无线网络，未擅自切换。\n请手动连接到 {} 后重试",
            target
        )),
        wifi::WifiOutcome::NotVisible => Err(format!(
            "附近没有找到 {}，请确认无线开关已打开、在覆盖范围内后重试",
            target
        )),
        wifi::WifiOutcome::NoProfile => Err(format!(
            "系统里没有保存 {} 的配置，请先在系统 Wi-Fi 列表里手动连接一次",
            target
        )),
        wifi::WifiOutcome::Timeout => Err(format!("连接 {} 超时，请稍后重试", target)),
        wifi::WifiOutcome::QueryFailed => {
            Err("读取无线网络信息失败，请稍后重试（可能是系统无线服务未就绪）".to_string())
        }
        wifi::WifiOutcome::ConnectFailed => Err(format!(
            "无法让系统连接到 {}，请确认无线开关已打开、密码正确后重试",
            target
        )),
        _ => Err(format!("无法使用 {}，请检查无线网络后重试", target)),
    }
}

/// GUI 手动登录结束后裁一次日志。
///
/// 裁剪命令排在本次登录所有日志之后：先把本次登录写完，再从最旧的行开始删，
/// 不会把最新一次登录的尾部截掉。
struct LoginLogTrim;

impl Drop for LoginLogTrim {
    fn drop(&mut self) {
        // 只排队，不等文件重写；登录结果立即返回给界面。
        logx::trim_async();
    }
}

fn login_blocking(
    app: tauri::AppHandle,
    username: String,
    password: String,
    operator: Option<String>,
) -> Result<AppState, String> {
    let _guard = lock_ignoring_poison(login_lock());
    // 手动登录不退出进程：本次登录的日志全部入队后再触发裁剪。
    let _log_trim = LoginLogTrim;
    // 开机自启正在跑的时候不要插队
    let _slot =
        try_auto_slot().ok_or_else(|| "自动认证正在进行，请稍后再试".to_string())?;
    logx::write("GUI", "手动登录请求");

    let cfg = config::try_load_config()?;
    // 明确选择优先；旧调用未传 operator 时仍支持从学号后缀推断。
    let operator = login_operator(&username, operator.as_deref(), cfg.operator)?;
    let username = normalize_user(&username);
    if username.is_empty() {
        return Err("请填写学号".into());
    }
    let password = if password.trim().is_empty() {
        if !same_saved_user(&username, &cfg.user) {
            return Err("学号已更换，请填写新账号的密码".into());
        }
        config::load_password()
    } else {
        password
    };
    if password.is_empty() {
        return Err("请填写密码".into());
    }

    // 网卡没拿到 IP / 默认路由时，界面登录以前只报错，用户只能自己去点 Wi-Fi。
    // 这里接上与自动巡查同一条安全流程，**只在 probe 报「网络尚未就绪」时**动手：
    // 已连着别的网络会被 ensure_connected 判成 OtherNetwork 拒绝切换，
    // 读不到无线状态、附近没有目标、没有已保存配置也都原样返回，绝不抢网。
    // DNS 失败、门户不可达属于另一类问题，不碰无线配置。
    let mut wifi_error: Option<String> = None;
    let mut probe = eportal::probe(&cfg.portal_host);

    // 节流只拦“真的要发认证请求”的重复提交。先探测再判断：
    // 已在线时用户往往只是确认状态，不该被 4 秒窗口挡住；
    // 非 Online 的情况在无线修复前拦下，避免重复触发联网流程。
    if !matches!(&probe, ProbeOutcome::Online) {
        if let Some(left) = throttle_left() {
            return Err(throttle_error(left));
        }
    }

    let no_route = needs_wifi_repair(&probe, &cfg);
    if no_route {
        let target = cfg.ssid.trim().to_string();
        logx::write("GUI", &format!("界面登录：无线未连接，尝试连接 {}", target));
        let _ = app.emit("login-phase", format!("正在连接 {}…", target));
        match repair_wifi_for_login(&cfg) {
            Ok(()) => {
                let _ = app.emit("login-phase", "正在认证…".to_string());
                // 修好无线后重探一次，拿到 302 里的 queryString 再提交认证
                probe = eportal::probe(&cfg.portal_host);
            }
            Err(why) => {
                logx::write("GUI", &format!("界面登录：连接无线失败（{}）", why));
                wifi_error = Some(why);
            }
        }
    }

    let session = match probe {
        ProbeOutcome::Captive(loc) => {
            PortalSession::from_location(&loc)
                .ok_or_else(|| "认证页地址里没有 queryString，可能是别的门户系统".to_string())?
        }
        ProbeOutcome::Online => {
            // 「已在线」只说明本机 IP 已认证，不代表用的是这个学号。
            // 如果这时无脑落盘，用户输错账号也会被保存，下次开机 --auto
            // 就拿着错凭据去登录，而且界面上学号与真实在线账号对不上。
            let client = PortalClient::new(&cfg.portal_host, cfg.portal_port);
            let info = client.online_info(None).ok();
            let online_user = info
                .as_ref()
                .and_then(|i| i.user_id.as_deref())
                .unwrap_or("")
                .trim();
            let input_user = bare_user_id(&username);

            match decide_online(&username, online_user) {
                OnlineDecision::Unknown => {
                    // 拿不到账号就不敢写盘，但也不必报错——用户此刻确实能上网
                    logx::write("GUI", "已在线但无法确认账号，凭据未保存");
                    return Ok(build_state(
                        info.as_ref(),
                        "当前已在线（未能确认账号，凭据未保存）",
                    ));
                }
                OnlineDecision::Mismatch => {
                    logx::write(
                        "GUI",
                        &format!(
                            "拒绝保存：在线账号={} 输入学号={}",
                            online_user, input_user
                        ),
                    );
                    return Err(format!(
                        "当前在线账号是 {}，与输入的 {} 不一致。\n要切换账号，请先点「注销」再登录。",
                        online_user, input_user
                    ));
                }
                OnlineDecision::Save => {}
            }

            // 这个分支没法验证密码（服务端已经在线，没有接口能试），所以只在
            // 「本来就没存过密码」时保存（首次配置场景）。已经有可用密码时绝不覆盖：
            // 用户随手输错一次就会被存下来，下一次开机 `--auto` 直接登不上，
            // 而界面还会显示"当前已在线"，很难联想到是这一步写坏的。
            let saved = config::load_password();
            let note = if saved.is_empty() {
                config::save_credentials(input_user, operator, &password)?;
                logx::write("GUI", "已在线且账号一致，首次保存凭据（密码未经验证）");
                "当前已在线"
            } else if saved != password {
                logx::write(
                    "GUI",
                    "已在线且账号一致，但输入的密码与已保存的不同；未经验证，不覆盖",
                );
                "当前已在线（密码未验证，已保留原密码）"
            } else {
                "当前已在线"
            };
            config::update(|c| {
                // 已在线分支同样保存本次选择的运营商（不影响凭据一致性）。
                c.operator = operator;
            })?;
            logx::write("GUI", "已在线且账号一致，跳过登录（凭据未经验证）");
            return Ok(build_state(info.as_ref(), note));
        }
        ProbeOutcome::Unknown(e) => {
            // 网卡还没就绪（开机后 Wi-Fi 尚未关联）：这句提示本身已经足够清楚
            if e.contains("网络尚未就绪") {
                // 上面已经尝试连过无线，具体失败原因比通用提示有用
                if let Some(why) = wifi_error {
                    return Err(format!("{}\n{}", e, why));
                }
                return Err(format!("{}\n请确认已连接 iHBUT，或稍等几秒再试", e));
            }
            // 未认证时校园网不解析公网 DNS，把这种情况单独说清楚，
            // 否则用户会以为 WiFi 断了
            if e.contains("Dns") || e.contains("dns") || e.contains("11001") {
                return Err(format!(
                    "DNS 未就绪（校园网未认证时通常如此）\n{}
请确认已连接 iHBUT 后重试",
                    e
                ));
            }
            return Err(format!("连不上网络：{}\n请确认已连接 iHBUT", e));
        }
    };

    let client = PortalClient::new(&cfg.portal_host, cfg.portal_port);
    // 到这里才真的把凭据发出去，从这一刻起算 4 秒；前面"已在线、跳过登录"
    // 的分支在上面就返回了，不会占用这个窗口。
    throttle_mark();
    let report = match client.login(&username, &password, operator, &session) {
        Ok(r) => r,
        Err(e) => {
            let text = e.to_string();
            if text.contains("账号或密码不正确") {
                logx::error("LOGIN", "服务端拒绝：账号或密码不匹配");
                // 完整参数只进日志：把这些摆在界面上，用户看了也不知道做什么
                logx::write(
                    "LOGIN",
                    &format!(
                        "诊断参数 wlanuserip={} wlanparameter={} service={}\
                         （若密码确认无误，多为接入参数与服务端记录不一致）",
                        session.access_ip, session.access_mac, operator.code()
                    ),
                );
                return Err("账号或密码不正确，请检查后重试".into());
            }
            return Err(text);
        }
    };

    let info = match client.wait_until_online(
        &username,
        report.user_index.as_deref(),
        eportal::VERIFY_ATTEMPTS,
        eportal::VERIFY_INTERVAL,
    ) {
        Ok(info) => info,
        Err(e) => {
            // 以前这里直接 `?`，日志里只剩一行"复核结束"，看不出是密码错还是
            // 门户没就绪——排障时只能靠猜。先记下来再判断要不要自愈。
            logx::error("LOGIN", &format!("手动登录未完成：{}", e));
            if matches!(e, EportalError::NotReady(_)) {
                if let Some(info) = heal_stuck_session(
                    &client,
                    &cfg,
                    &username,
                    &password,
                    operator,
                    &session,
                    report.user_index.as_deref(),
                ) {
                    config::save_credentials(&username, operator, &password)?;
                    logx::write("GUI", "手动登录成功（注销重登后）");
                    return Ok(build_state(Some(&info), "登录成功"));
                }
            }
            return Err(e.to_string());
        }
    };

    config::save_credentials(&username, operator, &password)?;
    logx::write("GUI", "手动登录成功");

    Ok(build_state(Some(&info), "登录成功"))
}

/// 复核一直 `wait` 时，注销掉这个"半登录"会话再登一次。
///
/// 背景（2026-12-03 20:59 现场）：提交认证返回 success、也拿到了 userIndex，
/// 但 `getOnlineUserInfo` 连回 12 次"用户信息不完整"。注销之后立刻重登，
/// 第 2 次复核就通过。门户侧留了个查不出用户信息的脏会话。
///
/// 只在 `loginSelfHeal` 打开时生效（默认关，先真机验证）；调用方只调一次，
/// 不存在自愈后再自愈的循环。
fn heal_stuck_session(
    client: &PortalClient,
    cfg: &config::AppConfig,
    username: &str,
    password: &str,
    operator: Operator,
    session: &PortalSession,
    user_index: Option<&str>,
) -> Option<OnlineInfo> {
    if !cfg.login_self_heal {
        return None;
    }
    let Some(index) = user_index.filter(|s| !s.trim().is_empty()) else {
        logx::write("LOGIN", "自愈跳过：本次没拿到 userIndex，无从注销");
        return None;
    };
    logx::write(
        "LOGIN",
        "复核持续未就绪：注销当前会话后重试一次（loginSelfHeal）",
    );
    match client.logout(index) {
        Ok(_) => logx::write("LOGOUT", "自愈：已注销半登录会话"),
        // 注销失败也继续重登：这个会话本来就查不出用户信息，多一条不会更糟
        Err(e) => logx::error("LOGOUT", &format!("自愈注销失败（继续重登）：{}", e)),
    }
    std::thread::sleep(Duration::from_millis(800));
    let report = match client.login(username, password, operator, session) {
        Ok(r) => r,
        Err(e) => {
            logx::error("LOGIN", &format!("自愈重登被拒：{}", e));
            return None;
        }
    };
    match client.wait_until_online(
        username,
        report.user_index.as_deref(),
        eportal::VERIFY_ATTEMPTS,
        eportal::VERIFY_INTERVAL,
    ) {
        Ok(info) => {
            logx::write("LOGIN", "自愈成功：注销重登后已在线");
            Some(info)
        }
        Err(e) => {
            logx::error("VERIFY", &format!("自愈后仍未就绪：{}", e));
            None
        }
    }
}

#[tauri::command]
async fn logout() -> Result<AppState, String> {
    tauri::async_runtime::spawn_blocking(logout_blocking)
        .await
        .map_err(|e| format!("注销任务失败：{}", e))?
}

fn logout_blocking() -> Result<AppState, String> {
    // 与 login 共用一把锁：注销跑到一半被登录插进来，会话会错乱
    let _guard = lock_ignoring_poison(login_lock());
    let _slot =
        try_auto_slot().ok_or_else(|| "自动认证正在进行，请稍后再试".to_string())?;
    logx::write("GUI", "手动注销请求");
    let cfg = config::load_config();
    let client = PortalClient::new(&cfg.portal_host, cfg.portal_port);

    let info = client
        .online_info(None)
        // 用户点的是「注销」，失败文案就该说注销；把技术细节留在后面
        .map_err(|e| format!("注销未完成：{}", e))?;
    let Some(user_index) = info.user_index.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(build_state(None, "当前未登录"));
    };

    client.logout(user_index).map_err(|e| e.to_string())?;
    Ok(build_state(None, "已注销，网络已断开，可随时重新登录"))
}

#[tauri::command]
async fn set_settings(username: String, operator: String, auto_start: bool) -> Result<AppState, String> {
    tauri::async_runtime::spawn_blocking(move || {
        set_settings_blocking(username, operator, auto_start)
    })
    .await
    .map_err(|e| format!("保存设置任务失败：{}", e))?
}

fn set_settings_blocking(username: String, operator: String, auto_start: bool) -> Result<AppState, String> {
    let _guard = lock_ignoring_poison(login_lock());
    // 配置损坏时先返回，避免已改变系统自启却无法保存配置。
    config::try_load_config()?;
    let previous_auto_start = autostart::is_enabled();
    let auto_start_changed = previous_auto_start != auto_start;
    if auto_start_changed {
        autostart::set_enabled(auto_start)?;
    }
    let cfg = match config::update(|c| {
        // 学号只在登录确认成功后保存，设置不能把新账号和旧密码配在一起。
        if let Some(op) = settings_operator(&username, &c.user, &operator) {
            c.operator = op;
        }
        c.auto_start = auto_start;
    }) {
        Ok(cfg) => cfg,
        Err(e) => {
            if auto_start_changed {
                if let Err(rollback) = autostart::set_enabled(previous_auto_start) {
                    return Err(format!("{}；恢复原自启状态失败：{}", e, rollback));
                }
            }
            return Err(e);
        }
    };
    logx::write(
        "GUI",
        &format!(
            "设置已保存：学号={} 运营商={} 开机自动登录={}",
            cfg.user,
            cfg.operator.label(),
            auto_start
        ),
    );
    // 配置与自启项已经落盘，锁的使命结束。后面的状态查询是只读的，
    // 不能让它把登录/注销挡住（门户 wait 时最坏约 20 秒）。
    drop(_guard);
    Ok(query_status(true))
}

/// 更新源返回的 JSON：
/// `{"version":"0.6.0","url":"https://…/setup.exe","notes":"…","sha256":"…","mirrors":["https://…"]}`
///
/// 安装包 URL 必须使用 HTTPS，`sha256` 必须是 64 位十六进制摘要。
/// `mirrors` 是可选的备用下载地址，按顺序尝试，摘要必须一致。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub version: String,
    pub url: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub mirrors: Vec<String>,
}

/// 只认 `主.次.修订` 三段数字，多余后缀忽略
fn parse_version(v: &str) -> (u32, u32, u32) {
    let mut it = v
        .trim()
        .trim_start_matches(['v', 'V'])
        .split('.')
        .map(|seg| {
            seg.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<u32>()
                .unwrap_or(0)
        });
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    )
}

const MIN_INSTALLER_BYTES: u64 = 1_000_000;
const MAX_INSTALLER_BYTES: u64 = 64 * 1024 * 1024;

/// 上次更新是否已经落地：目标版本不高于当前版本即视为成功。
///
/// 安装器会先关掉旧进程再替换文件；重启后版本没变（或更高），说明替换确实发生了。
/// 反过来，重启后仍是旧版本，就是安装没完成。
fn pending_is_done(want: &str, current: &str) -> bool {
    !want.trim().is_empty() && parse_version(want) <= parse_version(current)
}

/// 更新检查 / 下载用的 agent。
///
/// `try_proxy_from_env` 让代理环境下的用户也能更新（系统代理不走环境变量，
/// 但设了 HTTP_PROXY 的机器很常见；没有环境变量时它什么也不做）。
fn update_agent(timeout: Duration) -> ureq::Agent {
    // 解析顺序统一交给 net::agent：校园网的 IPv6 出口常常不通，
    // 按系统默认顺序会先撞黑洞，更新检查会白等到超时。
    net::agent(timeout, Duration::from_secs(8))
}

/// 拉取并校验更新清单。返回 `Ok(None)` 表示已是最新。
fn fetch_update() -> Result<Option<UpdateInfo>, String> {
    let cfg = config::load_config();
    let url = cfg.update_url.trim().to_string();
    if url.is_empty() {
        return Ok(None); // 留空 = 用户主动关掉了更新检查
    }
    let info = fetch_manifest_with_fallback(&url)?;
    Ok(if parse_version(&info.version) > parse_version(VERSION) {
        Some(info)
    } else {
        None
    })
}

/// 内置源失败时换另一个内置源再试一次。
///
/// 两个域名指向同一个 Pages 项目，内容逐字节一致。换域名期间最怕的就是
/// 「证书还没签好」「DNS 缓存还是 NXDOMAIN」把整条更新通道卡死，所以这里
/// 宁可多花一次请求。只有地址正好是内置默认值才回退——用户自己填的地址
/// 表示他有意选择，不能偷偷换到别处。
fn fetch_manifest_with_fallback(url: &str) -> Result<UpdateInfo, String> {
    let started = std::time::Instant::now();
    match fetch_manifest(url) {
        Ok(info) => Ok(info),
        Err(first) if url == config::UPDATE_URL => {
            logx::write(
                "UPDATE",
                &format!(
                    "主更新源失败（{}），{}ms 后改用备用源",
                    first,
                    started.elapsed().as_millis()
                ),
            );
            fetch_manifest(config::LEGACY_UPDATE_URL)
                .map_err(|second| format!("{}；备用源同样失败：{}", first, second))
        }
        Err(e) => Err(e),
    }
}

fn fetch_update_bytes(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let response = update_agent(Duration::from_secs(6)).get(url).call()
        .map_err(|e| format!("{} → {}", url, e))?;
    let mut bytes = Vec::new();
    response.into_reader().take(limit + 1).read_to_end(&mut bytes)
        .map_err(|e| format!("读取更新清单失败：{}", e))?;
    if bytes.len() as u64 > limit {
        return Err("更新清单或签名超过大小限制".into());
    }
    Ok(bytes)
}

fn fetch_manifest(url: &str) -> Result<UpdateInfo, String> {
    let bytes = fetch_update_bytes(url, 256 * 1024)?;
    if let Some(key) = update_signature::PUBLIC_KEY {
        // 已固定公钥的构建不允许在缺签、错签或网络失败时回退。
        if url.contains(['?', '#']) {
            return Err("签名更新源地址不能包含查询参数或片段".into());
        }
        let signature = fetch_update_bytes(&format!("{}.sig", url), 256)?;
        let signature = std::str::from_utf8(&signature).map_err(|e| e.to_string())?;
        update_signature::verify(&bytes, signature, key)?;
    }
    let info: UpdateInfo = serde_json::from_slice(&bytes)
        .map_err(|e| format!("{} 返回的不是预期格式：{}", url, e))?;
    validate_update_info(&info)?;
    Ok(info)
}

#[tauri::command]
fn update_signature_enabled() -> bool {
    update_signature::PUBLIC_KEY.is_some()
}

/// 未配置地址或已是最新返回 Ok(None)；失败返回 Err，由前端自动检查静默处理。
#[tauri::command]
async fn check_update() -> Result<Option<UpdateInfo>, String> {
    tauri::async_runtime::spawn_blocking(check_update_blocking)
        .await
        .map_err(|e| format!("检查更新任务失败：{}", e))?
}

fn check_update_blocking() -> Result<Option<UpdateInfo>, String> {
    let result = {
        let _quiet = logx::quiet_guard();
        fetch_update()
    };

    match result {
        Ok(Some(info)) => {
            logx::write(
                "UPDATE",
                &format!("发现新版本 {}（当前 {}）", info.version, VERSION),
            );
            Ok(Some(info))
        }
        Ok(None) => Ok(None),
        Err(e) => {
            logx::write("UPDATE", &format!("检查更新失败：{}", e));
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// 一键更新
//
// 下载并校验安装包，再按扩展名启动安装器：`.msi` 走 msiexec（perUser 静默），
// `.exe` 走 NSIS `/S /R /UPDATE`。用户在界面明确确认后才安装，主程序随即退出
// 释放 exe；退出用 watchdog 硬截止，避免安装器等 Restart Manager 超时。
// ---------------------------------------------------------------------------

/// 版本号只允许这些字符，避免 `version` 字段里塞 `..\..\` 把文件写到别处
fn safe_version(v: &str) -> String {
    let s: String = v
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();
    if s.is_empty() {
        "new".to_string()
    } else {
        s
    }
}

fn update_dir() -> Result<PathBuf, String> {
    let dir = config::local_dir()?.join("update");
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建更新目录失败：{}", e))?;
    Ok(dir)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn validate_update_info(info: &UpdateInfo) -> Result<&str, String> {
    if !info.url.trim().starts_with("https://") {
        return Err("更新包地址必须使用 HTTPS".into());
    }
    if let Some(bad) = info
        .mirrors
        .iter()
        .find(|u| !u.trim().is_empty() && !u.trim().starts_with("https://"))
    {
        return Err(format!("备用下载地址必须使用 HTTPS：{}", bad.trim()));
    }
    let digest = info.sha256.as_deref().unwrap_or("").trim();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("更新清单必须提供有效的 64 位十六进制 SHA256".into());
    }
    Ok(digest)
}

/// 把 pages.dev 上的安装包地址改写到自建域名。
///
/// 清单本体已经从自建域名取了，但 `url` 字段里写的还是 pages.dev——而那个域名
/// 正是国内最常连不上的地方，最坏情况是「能查到有新版、就是下不动」。两个域名
/// 指向同一个 Pages 项目，同一个文件，SHA-256 校验不受影响；原地址仍留在候选
/// 列表里，改写的这一条只是排到前面。
fn prefer_update_host(url: &str) -> Option<String> {
    const LEGACY_ORIGIN: &str = "https://ihbut-update.pages.dev";
    let rest = url.strip_prefix(LEGACY_ORIGIN)?;
    if !rest.starts_with('/') || rest.len() < 2 {
        return None;
    }
    let origin = config::UPDATE_URL.strip_suffix("/version.json")?;
    Some(format!("{}{}", origin, rest))
}

/// 安装包的全部候选地址：主地址在前，备用镜像按清单顺序，去重且忽略空串。
fn installer_urls(info: &UpdateInfo) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    for u in std::iter::once(&info.url).chain(info.mirrors.iter()) {
        let u = u.trim();
        // 先排自建域名，再排原始地址：能连上的那个先试，连不上自然轮回到原地址
        if let Some(fast) = prefer_update_host(u) {
            if !urls.contains(&fast) {
                urls.push(fast);
            }
        }
        if !u.is_empty() && !urls.iter().any(|x| x == u) {
            urls.push(u.to_string());
        }
    }
    urls
}

/// 下载并校验安装包，返回本地路径。
///
/// 校验三件套：HTTP 声明的大小要一致、文件头必须是 `MZ`（PE 可执行）、
/// SHA256 必须与更新源一致。任何一项不过都删掉重来，
/// 绝不把半个文件交给安装程序。
///
/// 主地址失败（被墙、404、网关换页）会依次尝试清单里的镜像，摘要仍然只有一个：
/// 换源不放松校验，只换传输通道。
fn download_installer(
    info: &UpdateInfo,
    mut progress: impl FnMut(u64, u64),
) -> Result<PathBuf, String> {
    let want = validate_update_info(info)?.to_string();
    // 安装包后缀跟随清单里的 URL：MSI 版下载成 .msi，msiexec 才肯认。
    let ext = if info.url.trim().to_ascii_lowercase().ends_with(".msi") {
        "msi"
    } else {
        "exe"
    };
    let dest = update_dir()?.join(format!("ihbut-login-{}.{}", safe_version(&info.version), ext));
    let urls = installer_urls(info);
    let mut last_err = String::new();
    for (i, url) in urls.iter().enumerate() {
        if i > 0 {
            logx::write("UPDATE", &format!("主地址失败，改用备用地址：{}", url));
        }
        match download_one(url, &dest, &want, &mut progress) {
            Ok(()) => {
                return Ok(dest);
            }
            Err(e) => {
                last_err = e;
                // 校验失败说明内容本身不对，换地址也没意义；只有传输层失败才继续换源
                if last_err.contains("校验失败") || last_err.contains("不是可执行文件") {
                    break;
                }
            }
        }
    }
    Err(last_err)
}

fn download_one(
    url: &str,
    dest: &Path,
    want: &str,
    progress: &mut impl FnMut(u64, u64),
) -> Result<(), String> {
    // 每次下载使用独立文件，避免并发入口互相截断或清理对方的临时文件。
    let tmp = dest.with_file_name(format!(
        "{}.{}.{}.part",
        dest.file_stem().and_then(|s| s.to_str()).unwrap_or("installer"),
        std::process::id(),
        UPDATE_DOWNLOAD_SEQ.fetch_add(1, Ordering::Relaxed)
    ));

    let resp = match update_agent(Duration::from_secs(300)).get(url).call() {
        Ok(resp) => resp,
        Err(e) => return Err(format!("下载失败：{}", e)),
    };
    let total = resp
        .header("content-length")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    if total > MAX_INSTALLER_BYTES {
        return Err("安装包体积异常，已中止".into());
    }

    let mut reader = resp.into_reader();
    let mut file = std::fs::File::create(&tmp).map_err(|e| format!("写入安装包失败：{}", e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut done: u64 = 0;
    loop {
        let n = match std::io::Read::read(&mut reader, &mut buf) {
            Ok(n) => n,
            Err(e) => {
                drop(file);
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("下载中断：{}", e));
            }
        };
        if n == 0 {
            break;
        }
        done += n as u64;
        if done > MAX_INSTALLER_BYTES {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err("安装包超过大小上限，已中止".into());
        }
        hasher.update(&buf[..n]);
        if let Err(e) = std::io::Write::write_all(&mut file, &buf[..n]) {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("写入安装包失败：{}", e));
        }
        progress(done, total);
    }
    let _ = std::io::Write::flush(&mut file);
    drop(file);

    // 字节流已经收完，接下来是本地校验（大小、PE 头、sha256）
    UPDATE_STAGE.store(3, Ordering::Relaxed);

    let bail = |tmp: &Path, msg: String| -> Result<(), String> {
        let _ = std::fs::remove_file(tmp);
        Err(msg)
    };

    if done < MIN_INSTALLER_BYTES {
        return bail(&tmp, format!("下载不完整（只有 {} 字节）", done));
    }
    if total > 0 && done != total {
        return bail(
            &tmp,
            format!("下载不完整（{} / {} 字节）", done, total),
        );
    }
    // 两种合法安装包：PE（setup.exe 以 MZ 开头）与 MSI（OLE 复合文档头）。
    // 其余内容基本可断定是网关换页或错误页。
    let mut head = [0u8; 8];
    {
        use std::io::Read;
        let mut f = match std::fs::File::open(&tmp) {
            Ok(f) => f,
            Err(e) => return bail(&tmp, format!("回读安装包失败：{}", e)),
        };
        if let Err(e) = f.read_exact(&mut head) {
            return bail(&tmp, format!("回读安装包失败：{}", e));
        }
    }
    let is_pe = head[0] == b'M' && head[1] == b'Z';
    let is_msi = head == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    if !is_pe && !is_msi {
        return bail(&tmp, "下载到的不是安装包（可能是错误页）".into());
    }
    let digest = hex(&hasher.finalize());
    if !want.eq_ignore_ascii_case(&digest) {
        return bail(
            &tmp,
            format!("安装包校验失败（期望 {}，实际 {}）", want, digest),
        );
    }
    std::fs::rename(&tmp, dest).map_err(|e| format!("保存安装包失败：{}", e))?;
    Ok(())
}

/// 更新安装前落盘的标记：安装器会把本进程关掉，新版启动时靠它判断这次到底装成没有。
///
/// 格式 `版本\t时间戳`。装成功 → 新版本读到的 VERSION 已经等于它；
/// 装失败 → 重启后还是旧版本，于是能明确提示"上次更新未完成"。
fn update_pending_path() -> Option<PathBuf> {
    config::local_dir().ok().map(|d| d.join("update-pending"))
}

fn mark_update_pending(version: &str) {
    if let Some(path) = update_pending_path() {
        let _ = std::fs::write(path, format!("{}\t{}", version, unix_now()));
    }
}

fn clear_update_pending() {
    if let Some(path) = update_pending_path() {
        let _ = std::fs::remove_file(path);
    }
}

/// 启动安装包，按扩展名分流：
///
/// - `.msi`（0.8.45 起）：`/qn` 静默、`/norestart` 不重启系统、`AUTOLAUNCHAPP=1`
///   让安装器结束时自己拉起新版本。安装范围是 perUser（WiX 模板已改），
///   所以**不需要管理员权限，也不会弹 UAC**。
/// - `.exe`（旧 NSIS 包）：保留 `/S /R /UPDATE`，用于从更老的版本平滑过渡。
///
/// 不再把自己复制成助手进程：主程序调用后自行退出，安装器等文件释放后完成替换。
fn launch_installer(installer: &Path, version: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("取程序路径失败：{}", e))?;
    if !autostart::is_installed(&exe) {
        return Err("这是开发版构建，请手动安装更新".into());
    }
    mark_update_pending(version);

    // 主程序马上要退出，窗口一消失用户会以为更新失败而去手动打开程序，
    // 结果反而占住 exe 让安装等上十几秒。发一条系统通知把状态留在屏幕右下角。
    let _ = notify_rust::Notification::new()
        .app_id(APP_AUMID)
        .summary("正在安装新版本")
        .body(&format!(
            "正在升级到 v{version}，几秒后会自动重新打开，请不要手动启动"
        ))
        .timeout(notify_rust::Timeout::Milliseconds(12_000))
        .show();

    let is_msi = installer
        .extension()
        .map(|e| e.to_string_lossy().eq_ignore_ascii_case("msi"))
        .unwrap_or(false);

    let mut command = if is_msi {
        let target = installer.display().to_string();
        // 每次安装留一份 msiexec 详细日志（同名 .install.log），下次再出现"安装慢"
        // 可以直接看到卡在哪个 action，而不是只能靠系统事件日志推断。
        let msi_log = installer.with_extension("install.log");
        logx::write(
            "UPDATE",
            &format!("启动 msiexec：/i {target} /qn /norestart AUTOLAUNCHAPP=1"),
        );
        let mut c = std::process::Command::new(system_tool("msiexec.exe")?);
        c.args(["/i", target.as_str(), "/qn", "/norestart"])
            .arg("/l*v")
            .arg(&msi_log)
            .arg("AUTOLAUNCHAPP=1");
        c
    } else {
        logx::write(
            "UPDATE",
            &format!("启动 NSIS 安装包：{} /S /R /UPDATE", installer.display()),
        );
        let mut c = std::process::Command::new(installer);
        c.args(["/S", "/R", "/UPDATE"]);
        c
    };

    match command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(_) => Ok(()),
        Err(e) => {
            // 没起来就别留下"更新中"的假记录
            clear_update_pending();
            Err(format!("启动安装程序失败：{}", e))
        }
    }
}

static UPDATE_BUSY: AtomicBool = AtomicBool::new(false);
static UPDATE_DOWNLOAD_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct UpdateDownloadGuard(windows_sys::Win32::Foundation::HANDLE);

impl UpdateDownloadGuard {
    fn acquire() -> Result<Self, String> {
        use windows_sys::Win32::Foundation::{GetLastError, SetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let name: Vec<u16> = "Local\\iHBUT-Login-update-download\0".encode_utf16().collect();
        // GetLastError 只在“对象已存在”时被写入，成功新建时不会清零；
        // 先归零，避免同一线程之前留下的 183 把新建误判成“已有下载”。
        unsafe { SetLastError(0) };
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(format!("无法获取更新下载锁：{}", std::io::Error::last_os_error()));
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
            return Err("已有更新下载正在进行，请稍候".into());
        }
        Ok(Self(handle))
    }
}

impl Drop for UpdateDownloadGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

/// 下载进度（已下载 / 总大小）。界面每 250ms 拉一次。
///
/// 不用 Tauri 事件而是轮询，是因为这里只有"一个数字在变"，轮询实现更短、
/// 也不依赖前端能不能拿到事件 API——更新是低频操作，几次 IPC 的开销无所谓。
static UPDATE_DONE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static UPDATE_TOTAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 更新阶段，供界面显示不同的文案/进度形态。
/// 0 空闲 / 1 检查更新 / 2 下载 / 3 校验 / 4 安装中
static UPDATE_STAGE: AtomicU8 = AtomicU8::new(0);

#[tauri::command]
fn update_progress() -> (u64, u64, u8) {
    (
        UPDATE_DONE.load(Ordering::Relaxed),
        UPDATE_TOTAL.load(Ordering::Relaxed),
        UPDATE_STAGE.load(Ordering::Relaxed),
    )
}

/// 界面明确确认后：下载 → 校验 → 启动安装器 → 退出自己。
#[tauri::command]
async fn install_update(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || install_update_blocking(app))
        .await
        .map_err(|e| {
            UPDATE_BUSY.store(false, Ordering::SeqCst);
            UPDATE_STAGE.store(0, Ordering::Relaxed);
            format!("安装更新任务失败：{}", e)
        })?
}

fn install_update_blocking(app: AppHandle) -> Result<(), String> {
    if UPDATE_BUSY
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("正在更新，请稍候".into());
    }

    let result = (|| -> Result<(), String> {
        let _update_guard = UpdateDownloadGuard::acquire()?;
        UPDATE_STAGE.store(1, Ordering::Relaxed);
        let info = fetch_update()?.ok_or_else(|| "当前已是最新版本".to_string())?;
        logx::write("UPDATE", &format!("开始下载 {}：{}", info.version, info.url));
        UPDATE_DONE.store(0, Ordering::Relaxed);
        UPDATE_TOTAL.store(0, Ordering::Relaxed);
        UPDATE_STAGE.store(2, Ordering::Relaxed);

        let path = download_installer(&info, |done, total| {
            UPDATE_DONE.store(done, Ordering::Relaxed);
            UPDATE_TOTAL.store(total, Ordering::Relaxed);
        })?;
        logx::write(
            "UPDATE",
            &format!("安装包已下载并校验通过：{}", path.display()),
        );

        UPDATE_STAGE.store(4, Ordering::Relaxed);

        // 先把本次运行的全部日志同步落盘并裁剪，再启动安装器。
        // watchdog 300ms 后会硬退出，异步队列里的内容来不及写盘；而 flush/trim
        // 不能放到 spawn 之后，否则会挤占「安装器检查文件」的窗口，重新触发
        // Restart Manager 干等（0.8.47→0.8.48 实测 20 秒）。
        logx::write("UPDATE", "更新就绪：日志落盘后启动安装程序并退出");
        logx::flush(Duration::from_millis(400));
        logx::trim_to_limit(Duration::from_millis(400));

        launch_installer(&path, &info.version)?;

        // 安装器启动后几百毫秒就会检查 exe 是否还被占用。这里不再等界面、也不走
        // WebView2 拆除：watchdog 到点直接结束进程，赶在检查前释放 exe。
        // 关键日志与裁剪已经在 spawn 前完成，硬退出不会再丢历史行。
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            std::process::exit(0);
        });
        app.exit(0);
        // app.exit 可能卡在 WebView2 拆除，watchdog 会兜底，这里不再等。
        Ok(())
    })();

    if result.is_err() {
        UPDATE_BUSY.store(false, Ordering::SeqCst);
        UPDATE_STAGE.store(0, Ordering::Relaxed);
    }
    result
}

/// MSI 卸载时调用：删掉计划任务与 Run 键。
///
/// 只清自启，不动 `%LOCALAPPDATA%\iHBUT-Login` 下的配置、DPAPI 凭据和日志；
/// 重装后不需要重新输入密码。清理失败不阻塞卸载（MSI 侧 Return="ignore"）。
fn run_uninstall_cleanup() -> i32 {
    match autostart::disable() {
        Ok(()) => {
            logx::write("AUTOSTART", "卸载清理：已移除计划任务与 Run 键");
            0
        }
        Err(e) => {
            logx::error("AUTOSTART", &format!("卸载清理失败：{}", e));
            1
        }
    }
}

/// 命令行自更新（`--self-update`）：与界面按钮同一条代码路径，便于自动化验证。
fn run_self_update() -> i32 {
    logx::init();
    let _update_guard = match UpdateDownloadGuard::acquire() {
        Ok(guard) => guard,
        Err(e) => {
            logx::error("UPDATE", &e);
            return 1;
        }
    };
    logx::write("UPDATE", "命令行自更新开始");
    let info = match fetch_update() {
        Ok(Some(i)) => i,
        Ok(None) => {
            logx::write("UPDATE", "已是最新版本");
            return 0;
        }
        Err(e) => {
            logx::error("UPDATE", &format!("检查更新失败：{}", e));
            return 1;
        }
    };
    logx::write(
        "UPDATE",
        &format!("目标版本 {} 当前 {}", info.version, VERSION),
    );

    let mut last_pct = 0u64;
    let path = match download_installer(&info, |done, total| {
        if total == 0 {
            return;
        }
        let pct = done * 100 / total;
        if pct >= last_pct + 20 {
            last_pct = pct;
            logx::write("UPDATE", &format!("下载进度 {}%", pct));
        }
    }) {
        Ok(p) => p,
        Err(e) => {
            logx::error("UPDATE", &format!("下载或校验失败：{}", e));
            return 1;
        }
    };
    logx::write("UPDATE", &format!("安装包就绪：{}", path.display()));

    if let Err(e) = launch_installer(&path, &info.version) {
        logx::error("UPDATE", &format!("启动安装程序失败：{}", e));
        return 1;
    }
    logx::write("UPDATE", "主程序退出，等待安装程序");
    0
}

// ---------------------------------------------------------------------------
// 开机更新提示（0.8.0）
//
// `--auto` 登录成功后派生一个独立进程，检查更新并在右下角弹系统通知。
// 检查放在子进程里，登录主流程立刻退出，开机耗时不受影响。
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Serialize, Deserialize)]
struct NotifyState {
    #[serde(default)]
    version: String,
    #[serde(default)]
    at: u64,
}

fn notify_state_path() -> Option<PathBuf> {
    config::local_dir()
        .ok()
        .map(|d| d.join("notify-state.json"))
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 同一版本 24 小时内只提示一次，避免每次开机都弹。
fn should_notify(version: &str) -> bool {
    let Some(path) = notify_state_path() else {
        return true;
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return true;
    };
    let Ok(state) = serde_json::from_str::<NotifyState>(&text) else {
        return true;
    };
    if state.version.trim() != version {
        return true;
    }
    unix_now().saturating_sub(state.at) >= 24 * 3600
}

fn mark_notified(version: &str) {
    let Some(path) = notify_state_path() else { return };
    let state = NotifyState {
        version: version.to_string(),
        at: unix_now(),
    };
    if let Ok(text) = serde_json::to_string(&state) {
        let _ = std::fs::write(path, text);
    }
}

fn notification_opens_update(response: &notify_rust::NotificationResponse) -> bool {
    matches!(response, notify_rust::NotificationResponse::Default)
        || matches!(response, notify_rust::NotificationResponse::Action(key) if key == "open-update")
}

/// 弹右下角原生通知；点击则拉起 GUI 的更新弹层。
///
/// 进程要活到系统报告激活或关闭：`notify-rust` 的点击回调是在本进程里收的，
/// 提前退出的话通知还在，但点它没有任何反应。
fn notify_and_wait(new_version: &str, mark: Option<&str>, target: Option<&Path>) -> i32 {
    let body = format!("v{} 已发布，当前 v{}。点击打开更新界面。", new_version, VERSION);
    let handle = match notify_rust::Notification::new()
        .app_id(APP_AUMID)
        .summary("iHBUT Login 有新版本")
        .body(&body)
        // Windows 的 Never 只对应 Long（约 25 秒）；Reminder 才会等待交互。
        .timeout(notify_rust::Timeout::Never)
        .urgency(notify_rust::Urgency::Critical)
        .action("open-update", "查看更新")
        .show()
    {
        Ok(h) => h,
        Err(e) => {
            logx::error("NOTIFY", &format!("显示通知失败：{}", e));
            return 1;
        }
    };
    logx::write("NOTIFY", "系统已接受通知，等待用户操作");
    // show 成功只表示系统接受请求；通知设置或免打扰仍可能阻止展示。
    if let Some(v) = mark {
        mark_notified(v);
    }

    // wait_for_action 在本机 4.19.0 的 Windows 实现中把正文点击也映射为
    // __closed，必须用完整响应区分激活与关闭。不能定时杀掉接收回调的进程。
    let result = handle.wait_for_response(|response: &notify_rust::NotificationResponse| {
        if !notification_opens_update(response) {
            logx::write("NOTIFY", &format!("通知未激活：{:?}", response));
            return;
        }
        logx::write("NOTIFY", "用户点击通知，打开更新界面");
        let exe = target.map(Path::to_path_buf).or_else(|| std::env::current_exe().ok());
        if let Some(exe) = exe {
            if let Err(e) = open_update_window(Some(exe.as_path()), None) {
                logx::error("NOTIFY", &format!("打开更新界面失败：{}", e));
            }
        }
    });
    if let Err(e) = result {
        logx::error("NOTIFY", &format!("等待通知响应失败：{}", e));
        return 1;
    }
    0
}

/// 检查和展示期间保持唯一通知进程，避免多个 --auto 先后退出后重复派生。
fn try_notify_slot() -> Result<Option<AutoSlot>, std::io::Error> {
    use windows_sys::Win32::Foundation::{GetLastError, SetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = "Local\\iHBUT-Login-notify\0".encode_utf16().collect();
    // 先清零，避免继承同线程之前留下的 ERROR_ALREADY_EXISTS
    unsafe { SetLastError(0) };
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let slot = AutoSlot(handle);
    Ok(if exists { None } else { Some(slot) })
}

/// 是否确实处在校园网环境（而不是家里宽带或手机热点上的普通公网）。
///
/// 判据二选一：
/// - 当前关联的 SSID 就是配置里的校园网；
/// - 门户 API 能应答（门户是校内地址，校外一般不可达）。
///
/// 确认不了就不自动弹更新窗口：用户在校外开机时不该被"更新"打断，这也是
/// "附近没有校园网就保持静默"的一部分。
fn campus_network_confirmed(cfg: &config::AppConfig) -> bool {
    let target = cfg.ssid.trim();
    if !target.is_empty() {
        if let Some(cur) = wifi::current_ssid(Duration::from_millis(1500)) {
            if cur.eq_ignore_ascii_case(target) {
                return true;
            }
        }
    }
    // 有线接入时读不到 SSID，用"门户 80 端口能不能连上"兜底：
    // 门户是校内地址，校外基本不可达；900ms 超时，开机路径也扛得住。
    eportal::portal_tcp_reachable(&cfg.portal_host)
}

/// `--notify-update [正式 exe 路径] [--instant]`：检查更新，有新版则开更新窗口。
/// 任何失败都静默退出。
fn run_notify_update() -> i32 {
    logx::init();
    let _slot = match try_notify_slot() {
        Ok(Some(slot)) => slot,
        Ok(None) => {
            logx::write("NOTIFY", "已有更新通知进程，本次跳过");
            return 0;
        }
        Err(e) => {
            logx::error("NOTIFY", &format!("获取通知互斥量失败：{}", e));
            return 1;
        }
    };
    // `--instant` 只用于人工验证链路：跳过开机延迟，仍走完整的检查与打开窗口。
    let instant = std::env::args().any(|a| a == "--instant");
    logx::write(
        "NOTIFY",
        &format!(
            "开机更新检查启动（当前 v{}，开机标识 {}）",
            VERSION,
            boot_stamp()
        ),
    );
    let cfg = config::load_config();
    if cfg.update_url.trim().is_empty() {
        logx::write("NOTIFY", "未配置更新地址，跳过");
        return 0;
    }
    // 正式程序路径优先用派生方显式传入的；没有就退回 current_exe。
    // 现在的提醒进程本身就从正式路径启动，退回也不会把程序装到临时目录去；
    // 但老版本可能派生过临时副本，参数缺失时宁可不动。
    let args: Vec<_> = std::env::args_os().collect();
    let target = args
        .iter()
        .position(|a| a == "--notify-update")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from)
        .filter(|p| p.exists());
    let Some(target) = target else {
        logx::error("NOTIFY", "没有拿到正式程序路径，本次不打开更新界面");
        return 1;
    };
    // 派生方已经确认过在校园网（`--on-campus`），就不必再查一次——
    // 开机初期 netsh 偶尔超时，重复检查反而可能把这次提醒误判成"不在校园网"。
    if !args.iter().any(|a| a == "--on-campus") && !campus_network_confirmed(&cfg) {
        logx::write(
            "NOTIFY",
            "当前不在校园网，跳过自动更新提醒（界面里仍可手动检查）",
        );
        return 0;
    }
    // 开机瞬间 DNS 可能还没完全就绪：失败时隔 15 秒再试一次，仍失败就等下个开机周期。
    let mut fetched = None;
    for attempt in 1..=2u32 {
        match fetch_update() {
            Ok(Some(i)) => {
                fetched = Some(i);
                break;
            }
            Ok(None) => {
                logx::write("NOTIFY", "已是最新版本");
                return 0;
            }
            Err(e) => {
                logx::write("NOTIFY", &format!("检查失败（第 {} 次）：{}", attempt, e));
                if attempt == 1 {
                    std::thread::sleep(Duration::from_secs(15));
                }
            }
        }
    }
    let Some(info) = fetched else {
        return 0;
    };
    if !should_notify(&info.version) {
        logx::write(
            "NOTIFY",
            &format!("v{} 24 小时内已提示过，跳过", info.version),
        );
        return 0;
    }
    logx::write(
        "NOTIFY",
        &format!("发现新版本 v{}（当前 v{}）", info.version, VERSION),
    );

    // 主要手段是把主窗口拉起来停在更新界面，而不是只发一条系统通知。
    //
    // 实测这类用户几乎不主动开界面：他们只在第一次配置时点过，之后全靠开机自启。
    // 系统通知要用户恰好看到、恰好点中才算送达，免打扰、通知设置、开机就去忙
    // 别的事都会让它失效；窗口开出来会在任务栏和屏幕上留得住，回来还能看到。
    wait_for_quiet(instant);

    // 只有窗口真的起来了才记"已提示"。
    //
    // 之前是先记账再开窗：开窗失败（安全软件拦截、路径失效）时用户什么都没看到，
    // 却被当成已提醒，之后 24 小时不再提示——"更新提醒不弹"有一半是这么来的。
    match open_update_window(Some(target.as_path()), Some(&info.version)) {
        Ok(()) => {
            mark_notified(&info.version);
            logx::write("NOTIFY", "已打开更新界面，本次提醒完成");
            0
        }
        Err(e) => {
            // 窗口拉不起来（进程创建被安全软件拦之类）才退回系统通知
            logx::error(
                "NOTIFY",
                &format!("打开更新界面失败：{}，改发系统通知", e),
            );
            notify_and_wait(&info.version, Some(&info.version), Some(target.as_path()))
        }
    }
}

/// 开机登录成功后等多久再弹更新窗口。
///
/// 开机那阵子输入法、网盘、聊天工具、杀软更新会一起往外弹，这时候再挤一个
/// 窗口进去既容易被盖住，也容易被当成"又是哪个流氓软件"。25 秒足够让最吵的
/// 那几个启动项先落地，又不会让提醒拖到两分钟——实测用户往往就在这一分钟内
/// 自己把更新点了，提醒反而成了多余的那一次。
const NOTIFY_DELAY: Duration = Duration::from_secs(25);

/// 用户在打字时最多再让几秒。
///
/// 原来是"最多再等 60 秒"，加上 25 秒基础延迟最坏 85 秒——用户早就干别的去了，
/// 弹出来反而像突然冒出来的窗口。现在整体不超过 30 秒，既不去顶正在输入的内容，
/// 也不会拖到用户已经忘记这回事。
const NOTIFY_MAX_DEFER: Duration = Duration::from_secs(5);

/// 距最近一次键鼠输入过了多久（毫秒）。取不到就当作"刚刚有输入"。
fn idle_ms() -> u32 {
    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    if unsafe { GetLastInputInfo(&mut info) } == 0 {
        return 0;
    }
    unsafe { GetTickCount() }.wrapping_sub(info.dwTime)
}

/// 等到用户停手再弹。
///
/// 到点就抢焦点是最招人烦的做法：开机后前几分钟往往正在输密码、回消息，
/// 窗口一跳出来就把正在打的字顶走了。这里多等一个"手停 5 秒"的时刻，
/// 但总延后不超过 `NOTIFY_MAX_DEFER`；一直有人操作就照弹，毕竟一版只提示一次。
fn wait_for_quiet(instant: bool) {
    if instant {
        logx::write("NOTIFY", "测试模式：跳过开机延迟，立即弹出");
        return;
    }
    logx::write(
        "NOTIFY",
        &format!(
            "将在 {:.0} 秒后弹出更新窗口（最多再避让输入 {:.0} 秒）",
            NOTIFY_DELAY.as_secs_f64(),
            NOTIFY_MAX_DEFER.as_secs_f64()
        ),
    );
    std::thread::sleep(NOTIFY_DELAY);
    let deadline = std::time::Instant::now() + NOTIFY_MAX_DEFER;
    let mut extra = 0u32;
    while idle_ms() < 5_000 {
        if std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
        extra += 500;
    }
    logx::write(
        "NOTIFY",
        &format!(
            "已等待 {:.0} 秒（其中避让输入 {:.1} 秒）",
            NOTIFY_DELAY.as_secs_f64() + extra as f64 / 1000.0,
            extra as f64 / 1000.0
        ),
    );
}

/// 派发方带来的目标版本是否已经过时（当前已经是这个版本或更新）。
///
/// 提醒会在队列里等一到两分钟，期间用户完全可能自己升级完了；窗口再弹出来
/// 只会是一个空弹层。空字符串表示没带版本（通知点击），一律按"不过时"处理。
fn update_notice_is_stale(want: &str) -> bool {
    !want.trim().is_empty() && parse_version(want) <= parse_version(VERSION)
}

/// 以 `--update <版本>` 启动正式安装路径，让主窗口开在更新界面上。
///
/// 带上"要提示的版本号"很重要：提醒可能在队列里等了两分钟，期间用户已经自己
/// 升级完了。窗口启动时用自己的编译期版本一比，就知道还该不该露面。
fn open_update_window(exe: Option<&Path>, expect: Option<&str>) -> std::io::Result<()> {
    let exe = match exe {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe()?,
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--update");
    if let Some(v) = expect {
        cmd.arg(v);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.spawn().map(|_| ())
}

/// `--notify-test`：不检查更新，直接弹一条测试通知，用于验证 AUMID 与点击链路。
fn run_notify_test() -> i32 {
    logx::init();
    logx::write("NOTIFY", "通知测试模式");
    notify_and_wait("9.9.9", None, None)
}

/// 同一开机周期的标识：墙钟秒 − 开机秒。
///
/// 这两个时间各自取整到秒，相减的结果会在相邻整数之间跳（实测同一分钟里能差 1 秒）。
/// 所以**任何地方都不能直接判等**，一律用 `same_boot` 带容差比较；否则同一开机周期
/// 会被当成"换了一次开机"，更新提醒可能重复派生，也可能被误判成已派发而不再弹。
fn boot_stamp() -> i64 {
    unix_now() as i64 - (system_uptime_ms() / 1000) as i64
}

/// 允许的误差：两次采样最多各差 1 秒，再留 1 秒余量。
const BOOT_STAMP_TOLERANCE_SECS: i64 = 2;

fn same_boot(stored: i64, current: i64) -> bool {
    // stored = 0 表示文件不存在/损坏，绝不能算成"同一次开机"
    stored != 0 && (stored - current).abs() <= BOOT_STAMP_TOLERANCE_SECS
}

/// 这一开机周期是否已经派生过通知进程。
///
/// 开机头几分钟里 `--check` 可能被拉起好几次（登录成功后一次、无线连上一次），
/// 每次都派生只会被互斥量挡掉，白起进程、多在日志里刷两行。
fn notifier_spawned_this_boot() -> bool {
    let Ok(dir) = config::local_dir() else {
        return false;
    };
    let stored = std::fs::read_to_string(dir.join("notifier-boot"))
        .ok()
        .and_then(|t| t.trim().parse::<i64>().ok())
        .unwrap_or(0);
    same_boot(stored, boot_stamp())
}

fn mark_notifier_spawned() {
    let Ok(dir) = config::local_dir() else {
        return;
    };
    let _ = std::fs::write(dir.join("notifier-boot"), boot_stamp().to_string());
}

/// 登录成功后调用：派生独立通知进程，不等待、不影响退出码。
fn spawn_update_notifier() {
    if notifier_spawned_this_boot() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    if !autostart::is_installed(&exe) {
        return;
    }
    let cfg = config::load_config();
    if cfg.update_url.trim().is_empty() {
        return;
    }
    // 不在校园网就不派生了：家里/热点下弹更新窗口不符合"没有校园网就静默"，
    // 也白白起一个进程。派生方已经确认过，子进程就不用再查。
    if !campus_network_confirmed(&cfg) {
        logx::write("NOTIFY", "当前不在校园网，不派发更新提醒");
        return;
    }
    // 直接以正式安装路径派生，不再复制一份 exe 到 %TEMP%。
    //
    // 原来的做法是把主程序复制成 `notifier-*.exe` 再执行，只为让提醒进程
    // 不锁住安装目录里的 exe。代价是"进程把可执行文件释放到临时目录并运行"，
    // 这正是行为检测里最典型的可疑形态——杀软把整个程序判为可疑时，
    // 这一步比登录本身更容易命中。改成直接派生后，磁盘上不再出现新的 exe。
    //
    // 代价：提醒进程在等待的 25 秒里会占住安装目录的 exe（Windows 不允许
    // 覆盖正在运行的镜像）。这段时间用户基本不会去点更新；万一真撞上，
    // NSIS 的 Restart Manager 负责处理仍占用安装目录的进程。
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--notify-update")
        .arg(&exe)
        .arg("--on-campus")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    use std::os::windows::process::CommandExt;
    // 计划任务已用 PT0S 取消时限，无需请求可能被 Job 拒绝的 BREAKAWAY。
    cmd.creation_flags(CREATE_NO_WINDOW);
    match cmd.spawn() {
        Ok(_) => {
            mark_notifier_spawned();
            logx::write("NOTIFY", "已派生更新检查进程（正式路径）");
        }
        Err(e) => {
            logx::write("NOTIFY", &format!("派生更新检查失败：{}", e));
        }
    }
}

/// 清理历史残留：超过一天的安装包、更新助手，以及旧版本留下的通知副本。
/// GUI 启动时回收；运行中的副本由 Windows 锁定，删除失败跳过，留待下次。
fn cleanup_update_files() {
    fn older_than_a_day(p: &Path) -> bool {
        p.metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() > 24 * 3600)
            .unwrap_or(false)
    }
    if let Ok(dir) = config::local_dir() {
        if let Ok(entries) = std::fs::read_dir(dir.join("update")) {
            for e in entries.flatten() {
                let p = e.path();
                if older_than_a_day(&p) {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }
    let tmp = std::env::temp_dir().join("iHBUT-Login");
    if let Ok(entries) = std::fs::read_dir(&tmp) {
        for e in entries.flatten() {
            let p = e.path();
            let is_helper = p
                .file_name()
                .map(|n| {
                    let name = n.to_string_lossy();
                    (name.starts_with("updater-") || name.starts_with("notifier-"))
                        && name.ends_with(".exe")
                })
                .unwrap_or(false);
            if is_helper && older_than_a_day(&p) {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

/// 只允许 http/https，再交给系统 URL 处理程序。
///
/// 认证页地址来自服务端 302 或门户页面里抓出来的链接——captive portal 网络
/// 本身不可信，不能让服务端一句话就打开 `file://` 或某个自定义协议。
fn open_in_browser(url: &str) -> Result<(), String> {
    let u = url.trim();
    if !(u.starts_with("http://") || u.starts_with("https://")) {
        return Err("只支持 http/https 地址".into());
    }
    // 直接调 ShellExecuteW，走的就是系统 URL 处理程序，效果与原来的
    // `rundll32 url.dll,FileProtocolHandler` 一致，但省掉一次中转进程。
    // 它在浏览器已运行时可能要等 DDE 握手（1~3 秒），所以放后台线程，
    // 让调用方立刻返回，与原先 `spawn()` 的非阻塞语义保持一致。
    let target = u.to_string();
    std::thread::spawn(move || {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
        let operation = wide("open");
        let file = wide(&target);

        // SAFETY: 两个指针都指向本作用域内以 NUL 结尾的 UTF-16 缓冲，且在调用期间
        // 保持有效；窗口句柄、参数、工作目录传空表示使用默认值。
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                operation.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        // ShellExecute 约定返回值 <= 32 表示失败；异步调用无法回传 Err，记进日志。
        if result as isize <= 32 {
            logx::write(
                "GUI",
                &format!("打开浏览器失败（ShellExecute={}）：{}", result as isize, target),
            );
        }
    });
    Ok(())
}

/// 用系统默认浏览器打开 http(s) 链接（下载新版用）
#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    logx::write("GUI", &format!("打开链接：{}", url.trim()));
    open_in_browser(&url)
}

#[tauri::command]
async fn open_portal() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(open_portal_blocking)
        .await
        .map_err(|e| format!("打开认证页任务失败：{}", e))?
}

fn open_portal_blocking() -> Result<(), String> {
    let cfg = config::load_config();
    let target = match eportal::probe(&cfg.portal_host) {
        ProbeOutcome::Captive(loc) => loc,
        ProbeOutcome::Online => format!("http://{}/eportal/success.jsp", cfg.portal_host),
        ProbeOutcome::Unknown(e) => return Err(format!("拿不到认证页：{}", e)),
    };
    logx::write("GUI", &format!("打开认证页：{}", target));
    open_in_browser(&target)
}

// 仅供本地 GUI 回填及显隐切换；保存方式仍为 DPAPI 加密。
#[tauri::command]
fn get_saved_password() -> String {
    config::load_password()
}

#[tauri::command]
fn read_logs(limit: Option<usize>) -> Vec<String> {
    // 上限与磁盘保留共用同一个值，避免界面承诺多于文件实际保留
    logx::read_tail(limit.unwrap_or(LOG_VIEW_LINES).clamp(1, logx::MAX_LINES))
}

#[tauri::command]
fn clear_logs() {
    logx::clear();
    logx::write("GUI", "日志已清空");
}

#[tauri::command]
fn log_file_path() -> String {
    logx::path_display()
}

/// 在资源管理器里打开日志所在目录
#[tauri::command]
fn open_log_dir() -> Result<(), String> {
    let dir = config::local_dir()?;
    std::process::Command::new(system_tool("explorer.exe")?)
        .arg(&dir)
        .spawn()
        .map_err(|e| format!("打开目录失败：{}", e))?;
    Ok(())
}

#[tauri::command]
fn quit_app(app: AppHandle) {
    logx::write("GUI", "用户退出程序");
    app.exit(0);
}

// ---------------------------------------------------------------------------
// 自动模式：开机一次性登录，成功后退出
// ---------------------------------------------------------------------------

/// 返回值即进程退出码：0 成功 / 1 认证失败 / 2 配置缺失 / 3 无认证页 / 4 网络不通
/// 开机到此刻的毫秒数。
///
/// 用 `GetTickCount64` —— 它统计的是系统启动以来的时间，
/// 在进程启动瞬间取一次，就等于「开机 → 本程序被拉起」的延迟。
fn system_uptime_ms() -> u64 {
    unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() }
}

/// 本进程从**系统创建它**到现在的时间（毫秒）。
///
/// 以前是用「uptime − 日志初始化耗时」反推，那个数字只能说明"日志开始计时"
/// 的位置，初始化之前的部分被算进了"进程还没起来"，读数会偏大。这里直接问
/// 系统要进程创建时间，拿不到才退回推算。
fn process_age_ms() -> Option<u64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    // FILETIME 是 100ns 为单位、起点 1601 年；转成毫秒只用于求差。
    let to_ms = |ft: FILETIME| {
        (((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64) / 10_000
    };
    unsafe {
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = creation;
        let mut kernel = creation;
        let mut user = creation;
        if GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        ) == 0
        {
            return None;
        }
        let mut now = creation;
        GetSystemTimeAsFileTime(&mut now);
        to_ms(now).checked_sub(to_ms(creation))
    }
}

/// 进程入口的实测时间点。
///
/// `main` 第一句就调用 [`mark_entry`]：这时加载器和静态初始化都已完成，但日志
/// 和业务代码还没开始。以前只有「系统创建进程」和「日志初始化之后」两个读数，
/// 中间那段一兩秒一直是黑盒，只能笼统归成"进程启动慢"。
struct EntryMark {
    /// 进入 `main` 的单调时钟
    at: Instant,
    /// 系统创建进程 → 进入 `main` 的毫秒数；取不到系统时间时为 `None`
    age_ms: Option<u64>,
}

static ENTRY_MARK: OnceLock<EntryMark> = OnceLock::new();

/// `main` 的第一句：记录进程入口时间。重复调用只保留最早的一次。
pub fn mark_entry() {
    ENTRY_MARK.get_or_init(|| EntryMark {
        at: Instant::now(),
        age_ms: process_age_ms(),
    });
}

/// 本轮及其分项均使用系统启动毫秒计数；程序累计计时仅作独立参考。
///
/// `config_ms` 是读配置 + 读凭据 + DPAPI 解密密码的耗时。它以前被算进
/// 「认证及其他处理」，冷启动时能把那一项撑到 8 秒以上，看起来像认证慢；
/// 单列出来才对得上日志里 CONFIG 那几行的时间戳。
fn log_summary(uptime_ms: u64, route_ms: u64, wifi_ms: u64, config_ms: u64, result: &str) {
    let now_ms = system_uptime_ms();
    let summary = format_auto_summary(
        uptime_ms,
        now_ms.saturating_sub(uptime_ms),
        route_ms,
        wifi_ms,
        config_ms,
        logx::elapsed_ms(),
        result,
    );
    for line in summary.lines() {
        logx::write("DONE", line);
    }
}

fn format_auto_summary(
    uptime_ms: u64,
    total_ms: u64,
    route_ms: u64,
    wifi_ms: u64,
    config_ms: u64,
    cumulative_ms: u128,
    result: &str,
) -> String {
    let other_ms = total_ms
        .saturating_sub(route_ms)
        .saturating_sub(wifi_ms)
        .saturating_sub(config_ms);
    format!(
        "──────── 开机自启耗时（截至本轮结果，不含后续通知派生）────────\n\
         开机 → 本轮开始   {:>7.2}s\n\
         本轮配置与解密    {:>7.2}s\n\
         本轮网络就绪等待  {:>7.2}s\n\
         本轮无线巡查      {:>7.2}s\n\
         本轮认证及其他处理 {:>7.2}s\n\
         本轮总耗时        {:>7.2}s\n\
         程序计时累计总耗时 {:>7.2}s（含此前各轮及轮间等待，不作为本轮分项）\n\
         开机 → 本轮结果   {:>7.2}s   结果：{}",
        uptime_ms as f64 / 1000.0,
        config_ms as f64 / 1000.0,
        route_ms as f64 / 1000.0,
        wifi_ms as f64 / 1000.0,
        other_ms as f64 / 1000.0,
        total_ms as f64 / 1000.0,
        cumulative_ms as f64 / 1000.0,
        (u128::from(uptime_ms) + u128::from(total_ms)) as f64 / 1000.0,
        result,
    )
}

/// `--auto` 在 Tauri builder 之前就 exit 了，单实例插件对它不生效。
/// 这里用命名互斥量兜住：开机自启还在跑的时候，重复的自动登录直接跳过，
/// 免得两个进程同时往服务端提交认证。
fn auto_instance_guard() -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, SetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = "Local\\iHBUT-Login-auto\0".encode_utf16().collect();
    // 先清零，避免同线程残留的 183 让本次新建被误判为“已有实例”
    unsafe { SetLastError(0) };
    let handle = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
    if handle.is_null() {
        return true; // 创建失败就不拦，宁可多跑一次
    }
    unsafe { GetLastError() != ERROR_ALREADY_EXISTS }
}

/// GUI 手动登录期间也占用同一个互斥量。
///
/// 开机自启正在重试（约 4 分钟）时，用户完全可能等不及去点「登录」。两个进程
/// 同时往服务端提交认证，而 eportal 的会话按 IP 索引，会互相顶掉。
///
/// 这里与 `auto_instance_guard` 的关键区别是**必须可以反复获取**：同一进程内
/// `CreateMutexW` 重入同样会返回 `ERROR_ALREADY_EXISTS`，如果像自启那边一样把
/// 句柄攥到进程退出，同一个 GUI 里第二次点登录就会被自己拦住。所以改成用完
/// 立刻 `CloseHandle`（Drop），只在一次登录期间持有。
struct AutoSlot(windows_sys::Win32::Foundation::HANDLE);

impl Drop for AutoSlot {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

fn try_auto_slot() -> Option<AutoSlot> {
    use windows_sys::Win32::Foundation::{GetLastError, SetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = "Local\\iHBUT-Login-auto\0".encode_utf16().collect();
    // 先清零，否则同线程此前的 183 会让“新建成功”被当成“已有登录在跑”
    unsafe { SetLastError(0) };
    let handle = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
    if handle.is_null() {
        return Some(AutoSlot(handle)); // 创建失败就不拦，宁可多跑一次
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        // 拿到的只是「已存在」的引用，不关掉就漏一个句柄
        unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
        return None;
    }
    Some(AutoSlot(handle))
}

/// 轮询等待默认路由出现，直到 `deadline`。
///
/// 开机时 Wi-Fi 往往已经关联、只差 DHCP 拿 IP，这几秒用 UDP connect 探测
/// 极快（微秒级）；而同一时刻去问 `netsh` 要等 8 秒（服务还没起完）。
fn wait_for_route(portal_host: &str, deadline: std::time::Instant) -> bool {
    while std::time::Instant::now() < deadline {
        if eportal::local_ip_for(portal_host).is_some() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    false
}

/// 退避时等「门户真的能连上」，最多等到 deadline。
///
/// 不能用 [`wait_for_route`]：它的判据是“本机有没有地址”，而 `local_ip_for` 走的是
/// UDP `connect`——**只查路由表、不发包**。无线断开但网卡还挂着旧地址时，路由表里
/// 那条默认路由依然在，它照样返回 `Some`，退避会被瞬间短路。
///
/// 2026-12-02 22:48 现场：12 次退避在 53 毫秒内跑完（`22:48:00.047~.100`），
/// 直接判「网络不通」，而此前那一轮里 12 次本该等 85 秒。用户是台式机 + USB 网卡，
/// 掉线后地址还在，正好命中这条。
///
/// 先睡再查：即使将来判据又被写弱，也不会退化成忙等。
fn wait_for_portal(portal_host: &str, deadline: std::time::Instant) -> bool {
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            return false;
        }
        let nap = Duration::from_millis(300).min(deadline - now);
        std::thread::sleep(nap);
        if eportal::portal_tcp_reachable(portal_host) {
            return true;
        }
    }
}

/// 开机自启的失败重试策略。
///
/// `run_auto` 内部已经有 12 次、约 88 秒的探测重试，但如果那天网络就是慢
/// （路由器比电脑晚起、或断电恢复后认证服务器还没就绪），一次失败就整天不再
/// 自动登录，用户只能手动点。这里再包一层：整体重来 3 轮、间隔 45 秒。
/// 只对「网络不通」重试，配置缺失和密码错误重试多少次都没用。
/// 巡查两次之间至少隔多久（秒）。
///
/// 只用来吸收"同一瞬间重复触发"的噪声；真正的并发保护是任务计划服务的
/// `MultipleInstancesPolicy=IgnoreNew`。这个值不能设大：断开（8003）和随后的
/// 连上（8001）可能只差几秒，窗口太宽会把真正该干活的那次吞掉。
const WATCH_MIN_GAP: u64 = 3;

/// 开机后多久以内算"刚开机"。
///
/// 这段时间里无线可能还没扫完、DHCP 还没下来，必须用完整的等待重试；
/// 过了这段时间的巡查要快：附近没有校园网就立刻退出。
const BOOT_WINDOW_MS: u64 = 5 * 60 * 1000;

fn watch_allowed() -> bool {
    let Ok(dir) = config::local_dir() else {
        return true;
    };
    let path = dir.join("watch-at");
    let now = unix_now();
    // 上次记录早于本次开机（关机前跑的）不能挡开机登录，所以按开机时刻比较。
    // 开机时刻本身带秒级抖动，这里留同样的容差，避免把"同一次开机"误判成上一次。
    let boot_at = boot_stamp() - BOOT_STAMP_TOLERANCE_SECS;
    if let Ok(text) = std::fs::read_to_string(&path) {
        let last = text.trim().parse::<i64>().unwrap_or(0);
        if last >= boot_at && now.saturating_sub(last.max(0) as u64) < WATCH_MIN_GAP {
            return false;
        }
    }
    let _ = std::fs::write(&path, now.to_string());
    true
}

/// `--check`：由计划任务的「无线变化 / 唤醒」事件触发，做一次快速巡查。
///
/// 在线就一次查询退出；不在线时才决定要不要真去连：**已经连着别的无线就绝不
/// 擅自切换**（那是用户自己的选择），没关联任何网络、且附近有校园网才主动连。
/// 开机那几分钟例外，交给完整等待重试。
fn run_check() -> i32 {
    // `--check` 是开机路径上真正先跑的一段：迁移任务模板、节流检查、读配置、
    // 首次探测都在进入 `run_auto` 之前完成。以前只把它们算进"日志→本轮开始"
    // 的差值里，分不清是哪一步慢；这里分段计时，进入自动登录前汇总一行。
    let check_started = Instant::now();
    logx::init();
    autostart::ensure_task_schema();
    let task_ms = check_started.elapsed().as_millis();
    if !watch_allowed() {
        logx::write("WATCH", "刚刚跑过，跳过本次");
        return 0;
    }
    let watch_ms = check_started.elapsed().as_millis().saturating_sub(task_ms);

    let cfg = match config::try_load_config() {
        Ok(c) => c,
        Err(e) => {
            logx::error("WATCH", &format!("配置不可读，跳过巡查：{}", e));
            return 0;
        }
    };
    let config_ms = check_started
        .elapsed()
        .as_millis()
        .saturating_sub(task_ms + watch_ms);

    let booting = system_uptime_ms() < BOOT_WINDOW_MS;

    // 先把跨进程互斥量拿到手，再去探测和登录。
    //
    // 计划任务的 MultipleInstancesPolicy=IgnoreNew 只能拦住"计划任务自己的"
    // 重复实例，拦不住用户此刻在界面里点登录/注销。之前只有开机路径加锁，
    // 开机 5 分钟后的断线重连是裸跑 `run_auto()`，两边会同时提交认证，
    // 而 eportal 的会话按 IP 索引，互相顶掉的表现就是"登录成功但马上掉线"。
    let _slot = match try_auto_slot() {
        Some(slot) => slot,
        None => {
            logx::write("WATCH", "界面正在登录或注销，跳过本次巡查");
            return 0;
        }
    };

    let probe_started = Instant::now();
    let outcome = eportal::probe(&cfg.portal_host);
    let probe_ms = probe_started.elapsed().as_millis();
    if booting && !matches!(&outcome, ProbeOutcome::Online) {
        logx::write(
            "START",
            &format!(
                "巡查准备（进入自动登录前）：任务模板 {task_ms}ms / 节流 {watch_ms}ms / 配置 {config_ms}ms / 首次探测 {probe_ms}ms"
            ),
        );
    }

    match outcome {
        ProbeOutcome::Online => {
            logx::write("WATCH", "在线，本轮无事");
            // 开机那次即使已在线也要查更新：用户平时不开界面，这是唯一的提醒时机
            if booting {
                spawn_update_notifier();
            }
            0
        }
        ProbeOutcome::Captive(_) => {
            logx::write("WATCH", "未认证，开始登录");
            if booting {
                run_auto_with_retry_locked()
            } else {
                run_auto()
            }
        }
        ProbeOutcome::Unknown(e) => {
            if booting {
                // 开机阶段网卡常常还没扫完，别用"看不见"当结论
                logx::write("WATCH", "网络未就绪（开机阶段），进入等待重试");
                return run_auto_with_retry_locked();
            }
            // 用户自己连着的网络（手机热点、别的校园网）不动：他换了网是他的选择，
            // 我们只负责在他没网可用时找一个能用的，不能反过来把他踢下线。
            if let Some(cur) = wifi::current_ssid(Duration::from_secs(3)) {
                if !cur.eq_ignore_ascii_case(cfg.ssid.trim()) {
                    logx::write("WATCH", &format!("当前连着 {}，不擅自切换", cur));
                    return 0;
                }
            }
            if !wifi::target_visible(&cfg.ssid, Duration::from_secs(6)) {
                logx::write(
                    "WATCH",
                    &format!("附近没有 {}，保持静默（{}）", cfg.ssid, e),
                );
                return 0;
            }
            logx::write("WATCH", "发现目标无线，开始连接");
            run_auto()
        }
    }
}

fn run_auto_with_retry() -> i32 {
    if !auto_instance_guard() {
        logx::write("START", "已有自动登录进程在运行，本次跳过");
        return 0;
    }

    // 老版本的任务只有「登录时触发」，而它跑的就是 `--auto`；不在这里补一次
    // 迁移，新任务永远没机会写进去（事件触发也就永远装不上）。
    autostart::ensure_task_schema();

    run_auto_with_retry_locked()
}

/// 在一条自动流程外面包一层匿名统计：只记录**最终结果**和总耗时。
///
/// 放在最外层是有意的——内部的 `run_auto` 会被重试最多 3 轮，包在里面会把一次
/// 开机记成三次。同步发送（不能丢线程，进程退出会把线程掐掉），但有硬预算兜住。
fn report_around<F: FnOnce() -> i32>(run: F) -> i32 {
    let started = Instant::now();
    let code = run();
    let outcome = if code != 0 {
        stats::Outcome::Fail
    } else if stats::take_online() {
        stats::Outcome::Online
    } else {
        stats::Outcome::Ok
    };
    // 2.5 秒：1.2 秒时连 TLS 握手都经常完不成（2026-12-03 多次实测），
    // 而这段跑在进程退出前，用户看不到，多等一秒没有体感代价。
    stats::send(outcome, started.elapsed().as_millis(), Duration::from_millis(2500));
    code
}

/// 已经持有 `Local\iHBUT-Login-auto` 互斥量时用的主体。
///
/// 互斥量是**跨进程**的命名对象，同一进程里再取一次同样会返回
/// `ERROR_ALREADY_EXISTS`，所以持锁的调用方必须走这个入口，不能回头再调
/// `run_auto_with_retry` 或 `try_auto_slot`（会把自己挡住）。
fn run_auto_with_retry_locked() -> i32 {
    const WAVES: u32 = 3;
    let mut code = 0;
    for wave in 1..=WAVES {
        if wave > 1 {
            logx::write("RETRY", &format!("整体重试 {}/{}，45 秒后再试", wave, WAVES));
            std::thread::sleep(Duration::from_secs(45));
        }
        code = run_auto();
        // 成功，或重试也没意义的情况：密码错 / 配置缺 / 无认证页 / 附近没有校园网。
        // 只有 code 4（网络不通，可能是路由器比电脑晚起）值得再等一轮。
        if (0..=3).contains(&code) || code == 5 || code == 6 {
            if wave > 1 && code == 0 {
                logx::write("RETRY", "重试后登录成功");
            }
            return code;
        }
    }
    logx::error("DONE", &format!("整体重试 {} 轮后仍失败", WAVES));
    code
}

fn run_auto() -> i32 {
    let uptime_ms = system_uptime_ms();
    let args: Vec<String> = std::env::args().collect();
    logx::write(
        "START",
        &format!("iHBUT Login v{} 自动登录模式，参数={:?}", VERSION, args),
    );
    logx::write(
        "START",
        &format!(
            "用户={} 系统={} 程序={}",
            std::env::var("USERNAME").unwrap_or_default(),
            std::env::consts::OS,
            std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        ),
    );

    // ---------- 量化：开机 → 本轮开始 ----------
    //
    // 拆成两段才分得清"计划任务拉起得晚"和"我们自己的启动逻辑慢"：
    // - `process_age` 是系统记录的进程创建时间到现在，含进程初始化全过程；
    // - `in_process_ms` 是日志初始化到现在的耗时，只覆盖初始化之后的部分。
    // 两者起点不同，不能相互替代，也不能相加。
    let boot_at = chrono::Local::now() - chrono::Duration::milliseconds(uptime_ms as i64);
    let in_process_ms = logx::elapsed_ms().min(u128::from(uptime_ms));
    // 取不到系统时间才退回推算，并在日志里标明，免得把推算值当实测值
    let (process_age, age_measured) = match process_age_ms() {
        Some(ms) => (ms.min(uptime_ms), true),
        None => (in_process_ms as u64, false),
    };
    let process_start_ms = uptime_ms.saturating_sub(process_age);
    logx::write(
        "START",
        &format!(
            "开机时间 {}（按 uptime 推算），开机后 {:.2}s 系统创建进程{}，进程内启动 {:.2}s（自日志初始化起算，自启机制：{}）",
            boot_at.format("%H:%M:%S"),
            process_start_ms as f64 / 1000.0,
            if age_measured { "（实测）" } else { "（推算）" },
            in_process_ms as f64 / 1000.0,
            autostart::mechanism()
        ),
    );
    // 再拆一层：创建→入口（加载器与静态初始化）/ 入口→日志 / 日志→本轮。
    // 三段首尾相接，都用本进程的单调时钟；最后和系统实测的 `process_age` 对账，
    // 差得大说明系统时间粒度或取数时机有问题，不能把分段当成精确到毫秒。
    match ENTRY_MARK.get() {
        Some(mark) => {
            let log_ms = logx::elapsed_ms().min(u128::from(uptime_ms));
            let entry_to_log = mark.at.elapsed().as_millis().saturating_sub(log_ms);
            match mark.age_ms {
                Some(create_to_entry) => {
                    let covered = u128::from(create_to_entry) + entry_to_log + log_ms;
                    logx::write(
                        "START",
                        &format!(
                            "启动分段：创建→入口 {:.2}s / 入口→日志 {:.2}s / 日志→本轮 {:.2}s；三段合计 {:.2}s，系统实测 {:.2}s，差 {}ms",
                            create_to_entry as f64 / 1000.0,
                            entry_to_log as f64 / 1000.0,
                            log_ms as f64 / 1000.0,
                            covered as f64 / 1000.0,
                            process_age as f64 / 1000.0,
                            u128::from(process_age).abs_diff(covered)
                        ),
                    );
                }
                None => logx::write(
                    "START",
                    &format!(
                        "启动分段：入口→日志 {:.2}s / 日志→本轮 {:.2}s（创建→入口未取到系统时间）",
                        entry_to_log as f64 / 1000.0,
                        log_ms as f64 / 1000.0
                    ),
                ),
            }
        }
        None => logx::write(
            "START",
            &format!(
                "启动分段：日志→本轮 {:.2}s（未记录进程入口时间）",
                in_process_ms as f64 / 1000.0
            ),
        ),
    }

    // 配置阶段单独计时：读配置、读凭据、DPAPI 解密密码。冷启动时这几步能被
    // 磁盘和杀软拖到 7 秒以上（2026-12-07 06:00 实测 3.7s + 3.87s），以前全
    // 算在「认证及其他处理」里，看着像认证慢。
    let config_started = Instant::now();
    let cfg = config::load_config();
    // 账号与密码分两次落盘：先写凭据（账号一起写进去），再写配置。万一第二步失败
    // 或进程被杀，配置里还是旧账号、凭据已经绑到新账号。这种半提交状态下必须以
    // 凭据里的账号为准，否则会拿"旧账号 + 新密码"去认证，必然失败还看不出原因。
    let bound = config::load_bound_user();
    let account = if bound.trim().is_empty() {
        cfg.user.clone()
    } else {
        bound
    };
    if normalize_user(&account) != normalize_user(&cfg.user) {
        logx::write(
            "CONFIG",
            &format!(
                "凭据绑定的账号是 {}，配置里是 {}，本次以凭据为准",
                normalize_user(&account),
                normalize_user(&cfg.user)
            ),
        );
    }
    // 老配置里可能存着 `20250000000@cmcc`：开机路径也必须先剥后缀，
    // 否则发出去的 userId 带后缀，门户返回纯学号，复核永远对不上。
    let user = normalize_user(&account);
    let operator = operator_from_suffix(&account).unwrap_or(cfg.operator);
    logx::write(
        "CONFIG",
        &format!(
            "学号={} 运营商={}({}) 门户=http://{}:{}",
            if user.is_empty() { "(未设置)" } else { &user },
            operator.code(),
            operator.label(),
            cfg.portal_host,
            cfg.portal_port
        ),
    );
    logx::write(
        "CONFIG",
        &format!(
            "目标 Wi-Fi={} 自动巡查={}",
            if cfg.ssid.is_empty() { "(未设置)" } else { &cfg.ssid },
            if cfg.wifi_auto { "开" } else { "关" }
        ),
    );

    let password = config::load_password();
    if user.is_empty() || password.is_empty() {
        logx::error("CONFIG", "缺少学号或密码（密码可能未保存或 DPAPI 解密失败）");
        logx::write("DONE", "自动登录终止（配置缺失）");
        return 2;
    }
    logx::write("CONFIG", &format!("密码已解密，长度 {} 位", password.len()));
    let config_ms = config_started.elapsed().as_millis() as u64;

    // 开机瞬间 WiFi 往往还没连上，探针第一次几乎必然失败。
    // 这里最多等约 90 秒，否则"开机自动登录"会因为网卡没起来而直接放弃。
    const RETRY_DELAYS: [u64; 12] = [2, 3, 4, 5, 6, 8, 10, 10, 10, 10, 10, 10];

    let mut attempt = 0usize;
    let mut wifi_checked = false;
    let mut route_ms = 0;
    let mut wifi_ms = 0;
    // 开机阶段网卡服务可能还没扫完，目标网络"扫不到"要给它几次机会；
    // 过了开机窗口还扫不到，就是真的不在覆盖范围内。
    let booting = uptime_ms < BOOT_WINDOW_MS;
    let mut hard_wifi_failures = 0u32;
    // 每轮开头都试一次缓存的接入参数：命中就跳过四路探针。
    //
    // 缓存的是 AC 下发的 NAS 参数（wlanacname / nasip / wlanparameter /
    // userlocation），它们在同一校园网里稳定不变；wlanuserip 每次现取。
    // 实测探针首果在 15ms ~ 1667ms 之间跳（冷启动时工作线程被系统推迟
    // 调度），这一段是整条链路上最不可控的等待，缓存命中时归零。
    //
    // 为什么放在循环里而不是循环前：开机第一遍通常还没拿到 IP，这时
    // `cached_session` 因取不到本机地址返回 None；等无线连上、`continue`
    // 回到这里才能命中。放在循环外只试一次，等于永远错过。
    //
    // 没有缓存时整段是空操作，行为与 0.8.32 一致。
    let cached = eportal::NasCache::load();
    let mut cache_miss_logged = None;
    let (mut session, mut used_cache) = loop {
        if let Some(cache) = &cached {
            let cache_probe_started = std::time::Instant::now();
            match eportal::cached_session(cache, &cfg.portal_host) {
                Ok(eportal::CachedProbe::Online) => {
                    logx::write(
                        "DONE",
                        &format!(
                            "当前已在线（缓存参数判定，自查 {}ms），程序计时累计耗时 {}ms",
                            cache_probe_started.elapsed().as_millis(),
                            logx::elapsed_ms()
                        ),
                    );
                    stats::mark_online();
                    log_summary(uptime_ms, route_ms, wifi_ms, config_ms, "已在线，无需登录");
                    spawn_update_notifier();
                    return 0;
                }
                Ok(eportal::CachedProbe::Session(s)) => {
                    logx::write(
                        "SESSION",
                        &format!(
                            "使用缓存接入参数（跳过探针，自查 {}ms）：wlanuserip={} wlanparameter={} queryString={} 字符",
                            cache_probe_started.elapsed().as_millis(),
                            s.access_ip,
                            s.access_mac,
                            s.query_string.len()
                        ),
                    );
                    break (s, true);
                }
                Err(miss) => {
                    if cache_miss_logged != Some(miss) {
                        let reason = match miss {
                            eportal::CacheMiss::NoIp => "本机还没有地址",
                            eportal::CacheMiss::PortalUnreachable => "门户不可达",
                        };
                        logx::write(
                            "SESSION",
                            &format!(
                                "缓存暂不可用（{}，自查 {}ms），本轮走探针",
                                reason,
                                cache_probe_started.elapsed().as_millis()
                            ),
                        );
                        cache_miss_logged = Some(miss);
                    }
                }
            }
        }
        match eportal::probe(&cfg.portal_host) {
            ProbeOutcome::Online => {
                logx::write(
                    "DONE",
                    &format!("当前已在线，无需登录，程序计时累计耗时 {}ms", logx::elapsed_ms()),
                );
                stats::mark_online();
                log_summary(uptime_ms, route_ms, wifi_ms, config_ms, "已在线，无需登录");
                spawn_update_notifier();
                return 0;
            }
            ProbeOutcome::Captive(loc) => match PortalSession::from_location(&loc) {
                Some(s) => {
                    logx::write(
                        "SESSION",
                        &format!(
                            "wlanuserip={} wlanparameter={} queryString={} 字符",
                            s.access_ip,
                            s.access_mac,
                            s.query_string.len()
                        ),
                    );
                    break (s, false);
                }
                None => {
                    logx::error("SESSION", "302 地址里没有 queryString，可能不是 eportal");
                    logx::write("DONE", "自动登录终止（无认证页参数）");
                    return 3;
                }
            },
            ProbeOutcome::Unknown(e) => {
                // 第一次探测就失败，最常见的原因是根本没连上校园网 Wi-Fi。
                // 先修无线，修好立刻重探一次（不消耗重试次数）。
                if !wifi_checked {
                    wifi_checked = true;

                    // 先给 DHCP 一点时间，再决定要不要问 netsh。
                    //
                    // 开机初期 `netsh wlan show interfaces` 实测要 7.9 秒
                    // （平时只有 149ms）——WLAN AutoConfig 服务自己都还没起完。
                    // 而这一段时间里，Wi-Fi 往往已经关联、只差一个 IP，用 UDP
                    // connect 轮询几毫秒就能发现。先轮询能省下那 8 秒。
                    let route_start_ms = system_uptime_ms();
                    // 只看"有没有 IP"不够：手动断开无线之后，网卡仍会挂着旧地址，
                    // 这时会误判成"网络已就绪"，于是跳过连无线、在死链路上空转到超时。
                    // 必须确认门户真的能连上，才算就绪。
                    //
                    // 这 6 秒是给 DHCP 和（万一）Windows 自动连接的窗口期。实测开机
                    // 时它常常白等：无线压根没关联，等多久都不会有路由。所以先给
                    // 一小段宽限，再用剩余预算查一次无线状态；只有明确"接口已断开"
                    // 才提前收工。查询失败/超时/状态不认识，都继续把剩下的时间
                    // 等完，最坏情况与原来的 6 秒相同，不会更慢。多接口机器只要
                    // 全部断开也算，否则那台 USB 网卡的台式机每次都要白等满 6 秒。
                    //
                    // 宽限从 1.2 秒收到 0.3 秒：2026-11-20 13:15 冷启动实测，链路本来
                    // 就是断开的，这 1.2 秒什么都没等到，纯属白等。降到 0.3 秒仍能接住
                    // "刚关联、只差 IP"的情况；更慢的情况由后面的扫描分支兜住。
                    let deadline = std::time::Instant::now() + Duration::from_secs(6);
                    let grace = (std::time::Instant::now() + Duration::from_millis(300)).min(deadline);
                    let mut route_ready = wait_for_route(&cfg.portal_host, grace);
                    let mut cut_short = false;
                    if !route_ready && cfg.wifi_auto && !cfg.ssid.trim().is_empty() {
                        // 最多 2 秒，且不超过总预算
                        let budget = deadline
                            .saturating_duration_since(std::time::Instant::now())
                            .min(Duration::from_secs(2));
                        let started = std::time::Instant::now();
                        let link = if budget.is_zero() {
                            wifi::WlanLink::QueryFailed
                        } else {
                            wifi::wlan_link(budget)
                        };
                        logx::write(
                            "WIFI",
                            &format!(
                                "无线状态：{}（{}ms）",
                                link.reason(),
                                started.elapsed().as_millis()
                            ),
                        );
                        cut_short = link.is_disconnected();
                    }
                    if !route_ready && !cut_short {
                        route_ready = wait_for_route(&cfg.portal_host, deadline);
                    }
                    let route_ready = route_ready && eportal::portal_tcp_reachable(&cfg.portal_host);
                    route_ms = system_uptime_ms().saturating_sub(route_start_ms);
                    if route_ready {
                        let ip = eportal::local_ip_for(&cfg.portal_host).unwrap_or_default();
                        logx::write("WIFI", &format!("网络已就绪（{}），跳过无线巡查", ip));
                        continue;
                    }

                    if cfg.wifi_auto {
                        logx::write("WIFI", "认证页不可达，开始巡查无线网络");
                        let wifi_start_ms = system_uptime_ms();
                        let (outcome, ms) = wifi::ensure_connected(
                            &cfg.ssid,
                            &cfg.portal_host,
                            Duration::from_secs(30),
                        );
                        wifi_ms = system_uptime_ms().saturating_sub(wifi_start_ms);
                        if outcome.ok() {
                            continue;
                        }
                        logx::error(
                            "WIFI",
                            &format!(
                                "无线未就绪（{:?}），继续等待网络，共 {}ms",
                                outcome, ms
                            ),
                        );
                        // 这几种结果再等也不会自己变好：附近没有校园网、系统里没存配置、
                        // 或者用户正连着别的网络（我们绝不抢）。开机窗口内给三次机会，
                        // 之后立刻收工，别把后台进程拖成好几分钟。
                        let hopeless = matches!(
                            outcome,
                            wifi::WifiOutcome::NotVisible
                                | wifi::WifiOutcome::NoProfile
                                | wifi::WifiOutcome::NoTarget
                                | wifi::WifiOutcome::OtherNetwork
                                | wifi::WifiOutcome::UnknownState
                        );
                        if hopeless {
                            hard_wifi_failures += 1;
                            if !booting || hard_wifi_failures >= 3 {
                                logx::write(
                                    "DONE",
                                    &format!(
                                        "附近没有可用的 {}，本次自动登录结束（{:?}）",
                                        cfg.ssid, outcome
                                    ),
                                );
                                log_summary(uptime_ms, route_ms, wifi_ms, config_ms, "未发现目标无线");
                                return 5;
                            }
                        }
                    }
                }

                attempt += 1;
                // 非开机阶段不该在这里久留：Wi-Fi 事件触发的巡查如果二十秒还拿不到
                // 网络，就结束等下一次事件（换教室、唤醒都会再触发）。
                // 开机阶段仍然用满 12 次退避，给 DHCP 和 WLAN 服务留时间。
                let max_attempts = if booting { RETRY_DELAYS.len() } else { 5 };
                if attempt >= max_attempts {
                    logx::error(
                        "PROBE",
                        &format!("等待 {} 次后仍无网络：{}", attempt, e),
                    );
                    log_summary(uptime_ms, route_ms, wifi_ms, config_ms, "网络不通");
                    return 4;
                }
                let wait = RETRY_DELAYS[attempt - 1];
                logx::write(
                    "PROBE",
                    &format!("第 {} 次探测未就绪（{}），{} 秒后重试", attempt, e, wait),
                );
                // 边退避边探门户，通了就立刻进下一轮。
                //
                // 原来是无条件 sleep：2026-11-20 08:02 冷启动里，判完"未就绪"
                // 之后约 1.4 秒 Windows 就把无线连上了，我们却睡满 2 秒才复查，
                // 白扔掉一段已经能用的时间。等满时长仍不通报废，行为与原来一致。
                //
                // 判据必须是「门户能连上」，不能用「本机有地址」：后者是 UDP connect
                // 查路由表得来的，链路断了地址还在时恒为真，退避会退化成忙等
                // （见 [`wait_for_portal`] 的注释）。
                wait_for_portal(
                    &cfg.portal_host,
                    std::time::Instant::now() + Duration::from_secs(wait),
                );
            }
        }
    };

    let client_started = std::time::Instant::now();
    let client = PortalClient::new(&cfg.portal_host, cfg.portal_port);
    let client_ms = client_started.elapsed().as_millis();

    for round in 1..=2 {
        if round == 1 {
            // 把「构造客户端」的耗时单列出来：日志里从"使用缓存接入参数"到本行
            // 曾经出现 550/1166/615ms 的空档，必须先分清是构造慢、还是写日志被阻塞。
            logx::write(
                "LOGIN",
                &format!(
                    "=== 第 1 轮 ===（客户端构造 {}ms，参数来源：{}）",
                    client_ms,
                    if used_cache { "缓存" } else { "探针" }
                ),
            );
        } else {
            logx::write("LOGIN", &format!("=== 第 {} 轮 ===", round));
        }

        let mut submit_accepted = false;
        match client.login(&user, &password, operator, &session) {
            Ok(report) => {
                submit_accepted = true;
                logx::write(
                    "LOGIN",
                    &format!(
                        "请求已受理 userIndex={} 字符",
                        report.user_index.as_ref().map(|s| s.len()).unwrap_or(0)
                    ),
                );
                let verified = match client.wait_until_online(
                    &user,
                    report.user_index.as_deref(),
                    eportal::VERIFY_ATTEMPTS,
                    eportal::VERIFY_INTERVAL,
                ) {
                    // 门户「受理了但认不全」：注销重登一次，好过等到下次开机
                    Err(EportalError::NotReady(msg)) => {
                        logx::error("VERIFY", &msg);
                        match heal_stuck_session(
                            &client,
                            &cfg,
                            &user,
                            &password,
                            operator,
                            &session,
                            report.user_index.as_deref(),
                        ) {
                            Some(info) => Ok(info),
                            None => Err(EportalError::NotReady(msg)),
                        }
                    }
                    other => other,
                };
                match verified {
                    Ok(info) => {
                        // 这一轮的参数是服务端认可的，记下来供下次开机跳过探针
                        eportal::remember_session(&session);
                        logx::write(
                            "DONE",
                            &format!(
                                "登录成功 ip={} service={} 套餐={}",
                                info.user_ip.as_deref().unwrap_or("-"),
                                info.service.as_deref().unwrap_or("-"),
                                info.user_package.as_deref().unwrap_or("-")
                            ),
                        );
                        log_summary(uptime_ms, route_ms, wifi_ms, config_ms, "登录成功");
                        spawn_update_notifier();
                        return 0;
                    }
                    Err(e) => logx::error("VERIFY", &e.to_string()),
                }
            }
            Err(e) => {
                let text = e.to_string();
                logx::error("LOGIN", &format!("登录被拒：{}", text));
                // 账号/密码类错误重试没有意义，只会往服务端的失败计数上再加一次
                if text.contains("账号或密码不正确") {
                    log_summary(uptime_ms, route_ms, wifi_ms, config_ms, "账号或密码不正确，停止重试");
                    return 1;
                }
            }
        }

        if round == 1 {
            // 只有缓存参数在提交阶段未被服务端受理，才判定缓存失配并清除。
            // 复核阶段失败说明 login 已受理，保留缓存供下次启动复用。
            if used_cache && !submit_accepted {
                eportal::forget_session();
            } else if used_cache {
                logx::write(
                    "SESSION",
                    "缓存参数已被服务端受理，保留缓存（复核失败与参数无关）",
                );
            }
            let backoff_started = std::time::Instant::now();
            std::thread::sleep(Duration::from_secs(2));
            logx::write(
                "PROBE",
                &format!(
                    "等待结束（{}ms，标称 2000ms），重新探测尝试刷新接入参数",
                    backoff_started.elapsed().as_millis()
                ),
            );
            match eportal::probe(&cfg.portal_host) {
                ProbeOutcome::Online => {
                    logx::write(
                        "DONE",
                        &format!("第二轮前检测到已在线，程序计时累计耗时 {}ms", logx::elapsed_ms()),
                    );
                    stats::mark_online();
                    log_summary(uptime_ms, route_ms, wifi_ms, config_ms, "已在线，无需登录");
                    spawn_update_notifier();
                    return 0;
                }
                ProbeOutcome::Captive(loc) => {
                    if let Some(s) = PortalSession::from_location(&loc) {
                        logx::write("SESSION", "接入参数已刷新，使用新 queryString 重试");
                        session = s;
                        used_cache = false;
                    }
                }
                ProbeOutcome::Unknown(_) => {}
            }
        }
    }

    logx::error(
        "DONE",
        &format!("自动登录失败，程序计时累计总耗时 {}ms", logx::elapsed_ms()),
    );
    log_summary(uptime_ms, route_ms, wifi_ms, config_ms, "登录失败");
    1
}

// ---------------------------------------------------------------------------
// GUI 模式
// ---------------------------------------------------------------------------

/// 自检用：跳过探针，直接用本机 IP/MAC 拼参数，走一遍完整登录。
///
/// 存在的意义：已在线时探针不会返回认证页，`login` 那段代码就跑不到，
/// 没法验证。这个入口让它随时可以对着真实服务端跑一次。
fn run_force_login() -> i32 {
    let Some(_slot) = try_auto_slot() else {
        logx::write("START", "已有登录进程在运行，跳过强制登录自检");
        return 0;
    };
    let cfg = config::load_config();
    let user = normalize_user(&cfg.user);
    let operator = operator_from_suffix(&cfg.user).unwrap_or(cfg.operator);
    let password = config::load_password();
    if user.is_empty() || password.is_empty() {
        logx::error("CONFIG", "缺少学号或密码");
        return 2;
    }
    let Some(ip) = eportal::local_ip_for(&cfg.portal_host) else {
        logx::error("PROBE", "取不到本机在校园网的 IP");
        return 4;
    };
    let mac = eportal::local_mac_for(&ip).unwrap_or_else(|| "00-00-00-00-00-00".into());
    let qs = eportal::build_query_string(&ip, &mac);
    let loc = format!("http://{}/eportal/index.jsp?{}", cfg.portal_host, qs);
    logx::write(
        "START",
        &format!("强制登录自检 wlanuserip={} wlanparameter={}", ip, mac),
    );
    let Some(session) = PortalSession::from_location(&loc) else {
        logx::error("SESSION", "参数拼装失败");
        return 3;
    };
    let client = PortalClient::new(&cfg.portal_host, cfg.portal_port);
    match client.login(&user, &password, operator, &session) {
        Ok(report) => {
            logx::write(
                "LOGIN",
                &format!(
                    "服务端受理 userIndex={} 字符",
                    report.user_index.as_ref().map(|s| s.len()).unwrap_or(0)
                ),
            );
            match client.wait_until_online(
                &user,
                report.user_index.as_deref(),
                eportal::VERIFY_ATTEMPTS,
                eportal::VERIFY_INTERVAL,
            ) {
                Ok(info) => {
                    logx::write(
                        "DONE",
                        &format!(
                            "登录成功 ip={} service={} 套餐={} 耗时 {}ms",
                            info.user_ip.as_deref().unwrap_or("-"),
                            info.service.as_deref().unwrap_or("-"),
                            info.user_package.as_deref().unwrap_or("-"),
                            logx::elapsed_ms()
                        ),
                    );
                    0
                }
                Err(e) => {
                    logx::error("VERIFY", &e.to_string());
                    1
                }
            }
        }
        Err(e) => {
            logx::error("LOGIN", &format!("登录被拒：{}", e));
            1
        }
    }
}

/// 前端按实测 devicePixelRatio 算好物理尺寸后调用。
/// Tauri 在混合 DPI 下会把 LogicalSize 按错误的缩放因子换算（实测 1.25 vs 1.75），
/// 直接用 PhysicalSize 才能得到设计所需的 CSS 视口宽度。
#[tauri::command]
fn fit_window(app: tauri::AppHandle, width: f64, height: f64) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.set_size(tauri::PhysicalSize::new(width, height));
        let _ = win.center();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

/// 退出前先把日志队列排空。
///
/// 日志改成"主线程入队、写线程落盘"之后，`std::process::exit` 会直接杀掉进程，
/// 队列里最后几行（往往正是结果行）就丢了。所有退出点统一走这里。
fn exit_flush(code: i32) -> ! {
    logx::flush(Duration::from_millis(1500));
    // 先让本次运行的所有日志落盘，再从最旧的行开始裁到上限。
    logx::trim_to_limit(Duration::from_millis(800));
    std::process::exit(code)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    logx::init();

    // panic 只会让当前命令失败，进程通常还活着——但用户看到的是一次"没反应"。
    // 记下来，下次排查至少有条线索。
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "未知位置".into());
        logx::error("PANIC", &format!("{} @ {}", info, loc));
    }));

    let argv: Vec<String> = std::env::args().collect();

    // MSI 卸载时由安装器调用：只清计划任务与 Run 键，配置/凭据/日志保留。
    // 必须放在 Tauri 初始化之前，否则会闪一下窗口。
    if argv.iter().any(|a| a == "--uninstall-cleanup") {
        exit_flush(run_uninstall_cleanup());
    }

    if argv.iter().any(|a| a == "--auto") {
        exit_flush(report_around(run_auto_with_retry));
    }

    // 计划任务的无线事件 / 唤醒 / 定时巡查都走这里
    if argv.iter().any(|a| a == "--check") {
        exit_flush(report_around(run_check));
    }

    if argv.iter().any(|a| a == "--force-login") {
        exit_flush(run_force_login());
    }

    if argv.iter().any(|a| a == "--self-update") {
        exit_flush(run_self_update());
    }

    // 开机更新提示：由 `--auto` 成功后派生，不启动 Tauri
    if argv.iter().any(|a| a == "--notify-update") {
        exit_flush(run_notify_update());
    }
    if argv.iter().any(|a| a == "--notify-test") {
        exit_flush(run_notify_test());
    }
    // 通知点击后带 `--update [版本]` 启动：界面初始化完直接打开更新弹层。
    // 版本号是排队期间的目标版本；当前已经是这个版本或更新，就别再拉窗口了
    // （实测：提醒在队列里等了两分钟，用户早已自己升级完，窗口空着弹出来）。
    if let Some(pos) = argv.iter().position(|a| a == "--update") {
        let want = argv.get(pos + 1).cloned().unwrap_or_default();
        if update_notice_is_stale(&want) {
            logx::write(
                "UPDATE",
                &format!("提醒已过期（目标 v{}，当前 v{}），不打开窗口", want, VERSION),
            );
            exit_flush(0);
        }
        OPEN_UPDATE.store(true, Ordering::SeqCst);
        UPDATE_LAUNCH.store(true, Ordering::SeqCst);
    }

    logx::write("START", &format!("iHBUT Login v{} GUI 模式启动", VERSION));
    read_update_marker();
    read_update_failure();

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
            // 已经在运行时，通知点击走这里：让前端打开更新弹层。
            // 同时置一次标记：万一前端监听还没挂上，下一次状态刷新也能补上。
            if let Some(pos) = args.iter().position(|a| a == "--update") {
                // 同样是过期的提醒就别开弹层（版本号由派发方带过来）
                let want = args.get(pos + 1).cloned().unwrap_or_default();
                if update_notice_is_stale(&want) {
                    logx::write("UPDATE", &format!("过期的更新提醒 v{}，忽略", want));
                    return;
                }
                OPEN_UPDATE.store(true, Ordering::SeqCst);
                let _ = app.emit("open-update", ());
            }
        }))
        .setup(|app| {
            // 重装或移动位置后，自启项里的路径要跟着改
            autostart::sync_with_config();

            // 清理上次更新留下的安装包与助手副本，不阻塞开窗
            std::thread::spawn(cleanup_update_files);

            if let Some(win) = app.get_webview_window("main") {
                // 尺寸由前端 fit_window 按实测 dpr 设定后再显示，避免开窗跳动；
                // 万一前端脚本出错，1.2 秒后强制显示，不会开不出来。
                let _ = win.set_min_size(Some(tauri::LogicalSize::new(820.0, 420.0)));
                let _ = win.set_zoom(1.0);
                let fallback = win.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(1200));
                    let _ = fallback.show();
                    let _ = fallback.set_focus();
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_app_state,
            refresh_state,
            confirm_pending_state,
            login,
            logout,
            set_settings,
            open_portal,
            get_saved_password,
            read_logs,
            clear_logs,
            log_file_path,
            open_log_dir,
            quit_app,
            fit_window,
            check_update,
            update_signature_enabled,
            update_launch,
            bring_to_front,
            take_open_update,
            install_update,
            update_progress,
            open_url
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn online_info_with(result: &str) -> eportal::OnlineInfo {
        eportal::OnlineInfo {
            result: Some(result.into()),
            ..Default::default()
        }
    }

    #[test]
    fn gui_login_repairs_wifi_only_when_no_route_and_enabled() {
        let mut cfg = config::AppConfig {
            ssid: "iHBUT".into(),
            wifi_auto: true,
            ..Default::default()
        };

        let no_route = ProbeOutcome::Unknown("网络尚未就绪（网卡还没拿到 IP 或默认路由）".into());
        assert!(needs_wifi_repair(&no_route, &cfg));

        // 关了自动巡查，或没配 SSID：界面登录不碰网络，只报原来那句提示
        cfg.wifi_auto = false;
        assert!(!needs_wifi_repair(&no_route, &cfg));
        cfg.wifi_auto = true;
        cfg.ssid = "   ".into();
        assert!(!needs_wifi_repair(&no_route, &cfg));

        // 已经在线 / 有认证页：都不是"没连无线"，不能去切网络
        cfg.ssid = "iHBUT".into();
        assert!(!needs_wifi_repair(&ProbeOutcome::Online, &cfg));
        assert!(!needs_wifi_repair(
            &ProbeOutcome::Captive("http://x/eportal/index.jsp?a=1".into()),
            &cfg
        ));
    }

    #[test]
    fn repair_covers_stale_ip_on_a_disconnected_adapter() {
        // 有地址、但系统明确说"单个接口已断开"：必须修。否则界面点登录只会
        // 得到一句"网络未就绪"，程序永远不会去连 Wi-Fi。
        assert!(unknown_needs_repair("所有探针均未返回有效结果", || {
            wifi::WlanLink::Disconnected
        }));

        // 连着别的网络 / 状态读不到 / 多网卡：不动用户的网络
        for link in [
            wifi::WlanLink::Connected,
            wifi::WlanLink::QueryFailed,
            wifi::WlanLink::Multiple,
            wifi::WlanLink::Unsupported,
        ] {
            assert!(
                !unknown_needs_repair("所有探针均未返回有效结果", || link),
                "{link:?} 不该触发修无线"
            );
        }

        // 没有地址：直接修，而且不必再去查一次无线状态
        assert!(unknown_needs_repair(
            "网络尚未就绪（网卡还没拿到 IP 或默认路由）",
            || panic!("这条分支不该查询无线状态")
        ));
    }

    #[test]
    fn wait_status_is_neither_online_nor_logged_out() {
        // 门户回 wait 时界面显示「未登录」会让已登录的人以为掉线；
        // 显示「当前在线」又没有证据。必须单独一条文案。
        let wait = online_info_with("wait");
        assert_eq!(status_text(&wait), "在线状态暂未确认，稍后自动复查");
        assert!(!wait.is_online() && wait.is_pending());

        assert_eq!(status_text(&online_info_with("success")), "当前在线");
        assert_eq!(status_text(&online_info_with("fail")), "未登录");
        assert_eq!(status_text(&online_info_with("-")), "未登录");
    }

    #[test]
    fn pending_flag_follows_only_wait() {
        for (result, want) in [
            ("success", false),
            ("wait", true),
            ("fail", false),
            ("", false),
        ] {
            let info = online_info_with(result);
            let mapped = Some(&info).map(|i| i.is_pending()).unwrap_or(false);
            assert_eq!(mapped, want, "result={result}");
        }
        assert!(!Option::<&eportal::OnlineInfo>::None
            .map(|i| i.is_pending())
            .unwrap_or(false));
    }

    #[test]
    fn stale_update_notice_is_ignored() {        // 排队期间用户已经升到当前版本（甚至更高）→ 不该再弹空窗口
        assert!(update_notice_is_stale(VERSION));
        assert!(update_notice_is_stale("0.0.1"));
        assert!(update_notice_is_stale(&format!("v{}", VERSION)));
        // 真的还有新版就照常提示
        assert!(!update_notice_is_stale("99.0.0"));
        // 没带版本（通知点击）不算过期
        assert!(!update_notice_is_stale(""));
        assert!(!update_notice_is_stale("  "));
    }

    #[test]
    fn idle_ms_reads_a_plausible_value() {
        // 取不到时返回 0，也算通过；这里主要防止 GetLastInputInfo 拿到的
        // dwTime 与 GetTickCount 不同源，算出个几天的荒谬值导致永远"有人在用"。
        assert!(idle_ms() < 24 * 3600 * 1000);
    }

    #[test]
    fn boot_stamp_tolerates_second_boundary() {
        // 墙钟和开机毫秒各自取整到秒，相减的结果会在相邻整数之间跳；
        // 直接判等会把同一次开机当成两次，更新提醒就可能重复弹或干脆不弹。
        let a = 1_760_000_000i64;
        assert!(same_boot(a, a));
        assert!(same_boot(a, a + 1), "差 1 秒是同一次开机");
        assert!(same_boot(a, a - 2), "容差范围内的负向抖动也算同一次");
        assert!(!same_boot(a, a + 3), "差 3 秒应视为另一次开机");
        assert!(!same_boot(0, a), "没有记录（0）不能算同一次开机");
    }

    #[test]
    #[ignore = "依赖真实网络"]
    fn live_update_path_survives_a_dead_primary_source() {
        // 走的就是 fetch_update 里那条路径：主源（自建域名）→ 回退（pages.dev）。
        // 换了域名之后最容易出岔子的正是这里——本机 DNS 还留着 NXDOMAIN、
        // 证书没签好、Pages 自定义域还在 pending。两边都不通才算失败。
        let info = fetch_manifest_with_fallback(config::UPDATE_URL)
            .expect("至少有一个更新源应能取到清单");
        assert_eq!(parse_version(&info.version).0, 1, "清单版本应形如 1.x.y");
        assert!(validate_update_info(&info).is_ok());
    }

    /// README「检查更新」一节的下载约束，以前只写在文档里，改坏了没人拦：
    /// 安装包地址与每个镜像都必须 HTTPS，`sha256` 必须是 64 位十六进制。
    #[test]
    fn update_manifest_rejects_insecure_or_incomplete_sources() {
        let good = || UpdateInfo {
            version: "1.0.6".into(),
            url: "https://a/x.msi".into(),
            notes: None,
            sha256: Some("0".repeat(64)),
            mirrors: Vec::new(),
        };
        assert_eq!(validate_update_info(&good()).unwrap(), "0".repeat(64));

        let plain_http = UpdateInfo {
            url: "http://a/x.msi".into(),
            ..good()
        };
        assert!(
            validate_update_info(&plain_http).is_err(),
            "明文 HTTP 会让安装包在校园网里被中间人替换"
        );

        let bad_mirror = UpdateInfo {
            mirrors: vec!["https://ok/x.msi".into(), "http://bad/x.msi".into()],
            ..good()
        };
        assert!(
            validate_update_info(&bad_mirror).is_err(),
            "镜像同样要 HTTPS，否则主源被墙时正好轮到最危险的那个"
        );

        for digest in ["", "abc", &"0".repeat(63), &"g".repeat(64)] {
            let info = UpdateInfo {
                sha256: Some(digest.to_string()),
                ..good()
            };
            assert!(
                validate_update_info(&info).is_err(),
                "摘要非法却通过了：{digest:?}"
            );
        }

        let missing = UpdateInfo {
            sha256: None,
            ..good()
        };
        assert!(validate_update_info(&missing).is_err(), "缺 sha256 必须失败");
    }

    #[test]
    fn installer_urls_keep_order_and_dedupe() {
        let info = UpdateInfo {
            version: "1.0.0".into(),
            url: "https://a/x.exe".into(),
            notes: None,
            sha256: Some("0".repeat(64)),
            mirrors: vec![
                " https://b/x.exe ".into(),
                "https://a/x.exe".into(),
                "   ".into(),
            ],
        };
        assert_eq!(
            installer_urls(&info),
            vec!["https://a/x.exe".to_string(), "https://b/x.exe".to_string()],
            "主地址在前、镜像去重、空串忽略"
        );
    }

    #[test]
    fn installer_url_prefers_the_custom_domain() {
        // 清单由自建域名提供，但 url 字段还写着 pages.dev——真正下载时先走
        // 自建域名，原地址退到第二位，摘要仍用同一个 SHA-256。
        let info = UpdateInfo {
            version: "1.0.4".into(),
            url: "https://ihbut-update.pages.dev/ihbut-login-1.0.4-x64-setup.msi".into(),
            notes: None,
            sha256: Some("0".repeat(64)),
            mirrors: vec!["https://example.com/mirror.msi".into()],
        };
        assert_eq!(
            installer_urls(&info),
            vec![
                "https://ihbut.hzhloverx.kdns.fr/ihbut-login-1.0.4-x64-setup.msi".to_string(),
                "https://ihbut-update.pages.dev/ihbut-login-1.0.4-x64-setup.msi".to_string(),
                "https://example.com/mirror.msi".to_string(),
            ]
        );
        assert_eq!(
            prefer_update_host("https://ihbut.hzhloverx.kdns.fr/a.msi"),
            None,
            "已经是自建域名，不该再改写"
        );
        assert_eq!(
            prefer_update_host("https://ihbut-update.pages.dev.evil/a.msi"),
            None,
            "只认完全一致的主机名"
        );
        assert_eq!(prefer_update_host("https://ihbut-update.pages.dev/"), None);
    }

    #[test]
    fn throttle_error_carries_seconds_for_ui_countdown() {
        let msg = throttle_error(3);
        let rest = msg
            .strip_prefix(THROTTLE_TAG)
            .expect("提示必须带机器可读前缀，否则界面没法倒计时");
        let (secs, text) = rest.split_once('\t').expect("前缀后要有制表符分隔");
        assert_eq!(secs, "3");
        assert!(text.starts_with("请等 3 秒再试"), "实际文案：{text}");
    }

    #[test]
    fn throttle_window_rounds_up_and_expires() {
        *lock_ignoring_poison(login_throttle()) = None;
        // 没打过点：不该拦
        assert_eq!(throttle_left(), None);

        throttle_mark();
        // 刚提交完，剩余不足 4 秒但向上取整仍是 4，界面不会显示 0 秒却还被拦
        assert_eq!(throttle_left(), Some(4));

        // 窗口过去之后自动放行，不需要任何人清理这个时间戳
        *lock_ignoring_poison(login_throttle()) =
            Some(std::time::Instant::now() - Duration::from_secs(5));
        assert_eq!(throttle_left(), None);
        *lock_ignoring_poison(login_throttle()) = None;
    }

    #[test]
    fn auto_summary_separates_network_wait_and_wifi() {
        let summary = format_auto_summary(10_000, 9_000, 6_000, 2_000, 0, 9_500, "登录成功");
        assert!(summary.contains("本轮网络就绪等待     6.00s"));
        assert!(summary.contains("本轮无线巡查         2.00s"));
        assert!(summary.contains("本轮认证及其他处理    1.00s"));
        assert!(summary.contains("本轮总耗时           9.00s"));
        assert!(summary.contains("开机 → 本轮结果     19.00s"));
        assert!(summary.contains("不含后续通知派生"));
        assert!(!summary.contains("完成退出"));
    }

    #[test]
    fn auto_summary_reports_config_time_separately() {
        // 2026-12-07 06:00 的真实形状：总 9.33s，配置与解密占 7.57s。
        // 以前这 7.57s 会全被算进「认证及其他处理」，看着像认证慢。
        let summary = format_auto_summary(10_000, 9_330, 300, 640, 7_570, 9_500, "登录成功");
        assert!(summary.contains("本轮配置与解密       7.57s"), "{summary}");
        assert!(summary.contains("本轮认证及其他处理    0.82s"), "{summary}");
        assert!(summary.contains("本轮总耗时           9.33s"));
    }

    #[test]
    fn auto_summary_keeps_previous_waves_out_of_current_wave() {
        let summary = format_auto_summary(160_000, 5_000, 2_000, 0, 0, 155_000, "已在线");
        assert!(summary.contains("本轮认证及其他处理    3.00s"));
        assert!(summary.contains("本轮总耗时           5.00s"));
        assert!(summary.contains("程序计时累计总耗时  155.00s"));
        assert!(summary.contains("含此前各轮及轮间等待，不作为本轮分项"));
        assert!(summary.contains("开机 → 本轮结果    165.00s"));
    }

    #[test]
    fn auto_summary_handles_no_wait_and_saturates_remainder() {
        let summary = format_auto_summary(10_000, 500, 0, 0, 0, 500, "已在线");
        assert!(summary.contains("本轮认证及其他处理    0.50s"));
        let summary = format_auto_summary(10_000, 500, 400, 200, 0, 500, "测试");
        assert!(summary.contains("本轮认证及其他处理    0.00s"));
        assert!(!summary.contains("无需重连"));
    }

    #[test]
    fn online_view_from_info() {
        let raw = r#"{"result":"success","userId":"20250000000","userName":"张三",
            "userIp":"10.0.0.101","service":"移动","userPackage":"学生代拨套餐",
            "maxLeavingTime":"100 天"}"#;
        let info: OnlineInfo = serde_json::from_str(raw).unwrap();
        let view = OnlineView::from(&info);
        assert_eq!(view.user_id, "20250000000");
        assert_eq!(view.service, "移动");
        assert_eq!(view.remain, "100 天");
    }

    #[test]
    fn notification_response_only_opens_on_activation() {
        use notify_rust::{CloseReason, NotificationResponse as R};
        assert!(notification_opens_update(&R::Default));
        assert!(notification_opens_update(&R::Action("open-update".into())));
        assert!(!notification_opens_update(&R::Action("unknown".into())));
        assert!(!notification_opens_update(&R::Reply("text".into())));
        for reason in [
            CloseReason::Expired,
            CloseReason::Dismissed,
            CloseReason::CloseAction,
            CloseReason::Other(0),
        ] {
            assert!(!notification_opens_update(&R::Closed(reason)));
        }
    }

    #[test]
    fn default_state_offline() {
        let s = AppState::default();
        assert!(!s.online);
        assert!(s.online_info.is_none());
    }

    #[test]
    fn bare_user_id_strips_operator_suffix() {
        assert_eq!(bare_user_id("20250000000"), "20250000000");
        assert_eq!(bare_user_id("20250000000@cmcc"), "20250000000");
        assert_eq!(bare_user_id("  20250000000@ctcc "), "20250000000");
        // 门户在失败时会给个 "-"，不能被当成有效学号
        assert_eq!(bare_user_id("-"), "-");
        assert_eq!(bare_user_id(""), "");
    }

    #[test]
    fn normalize_user_matches_what_portal_returns() {
        assert_eq!(normalize_user("20250000000"), "20250000000");
        assert_eq!(normalize_user(" 20250000000 "), "20250000000");
        assert_eq!(normalize_user("20250000000@cmcc"), "20250000000");
        // 只有后缀时不能留下一个 "@..." 当学号发出去
        assert_eq!(normalize_user("@cmcc"), "");
        // 门户失败时给的 "-" 原样保留，交由调用方判断
        assert_eq!(normalize_user("-"), "-");
    }

    #[test]
    fn operator_suffix_maps_to_three_carriers() {
        assert_eq!(operator_from_suffix("20250000000@cmcc"), Some(Operator::Yd));
        assert_eq!(operator_from_suffix("20250000000@CTCC"), Some(Operator::Dx));
        assert_eq!(operator_from_suffix(" 20250000000@Cucc "), Some(Operator::Lt));
        // 没有后缀、后缀不认识时不能瞎猜，沿用用户的选择
        assert_eq!(operator_from_suffix("20250000000"), None);
        assert_eq!(operator_from_suffix("20250000000@other"), None);
        assert_eq!(operator_from_suffix(""), None);
    }

    #[test]
    fn online_decision_matches_account() {
        // 一致（含运营商后缀）→ 可以保存
        assert_eq!(decide_online("20250000000", "20250000000"), OnlineDecision::Save);
        assert_eq!(
            decide_online("20250000000@cmcc", "20250000000"),
            OnlineDecision::Save
        );
        // 不一致 → 拒绝，避免把错凭据写进 DPAPI 让下次开机失败
        assert_eq!(
            decide_online("20250000000", "20250000001"),
            OnlineDecision::Mismatch
        );
        // 拿不到账号 → 不保存也不报错
        assert_eq!(decide_online("20250000000", ""), OnlineDecision::Unknown);
        assert_eq!(decide_online("20250000000", "  "), OnlineDecision::Unknown);
        assert_eq!(decide_online("20250000000", "-"), OnlineDecision::Unknown);
    }

    #[test]
    fn version_compare_ignores_prefix_and_suffix() {
        assert!(parse_version("v0.6.0") > parse_version("0.5.5"));
        assert_eq!(parse_version("0.6.0-beta.1"), parse_version("0.6.0"));
        assert!(parse_version("0.6.1") > parse_version("0.6.0"));
        assert_eq!(parse_version(""), (0, 0, 0));
    }

    #[test]
    fn pending_update_only_done_when_version_reached() {
        // 装成功：重启后已经是目标版本，或比它更新
        assert!(pending_is_done("0.8.18", "0.8.18"));
        assert!(pending_is_done("0.8.18", "0.8.19"));
        // 装失败：重启后还是旧版本
        assert!(!pending_is_done("0.8.18", "0.8.17"));
        // 空标记不算完成，避免把损坏文件当成成功
        assert!(!pending_is_done("", "0.8.18"));
    }

    #[test]
    fn safe_version_strips_path_tricks() {
        assert_eq!(safe_version("0.6.0"), "0.6.0");
        assert_eq!(safe_version(" 0.6.1 "), "0.6.1");
        // 版本号来自网络上的 JSON，绝不能让它拼出路径分隔符
        assert_eq!(safe_version("../../evil"), "....evil");
        assert!(!safe_version("1.0/../../x").contains('/'));
        assert_eq!(safe_version("   "), "new");
    }

    #[test]
    fn hex_is_lowercase_and_padded() {
        assert_eq!(hex(&[0x00, 0x1f, 0xff]), "001fff");
    }

    #[test]
    fn update_info_accepts_optional_sha256() {
        let json = r#"{"version":"0.6.1","url":"https://x/y.exe","notes":"修复",
                       "sha256":"ABCDEF"}"#;
        let info: UpdateInfo = serde_json::from_str(json).unwrap();
        assert_eq!(info.version, "0.6.1");
        assert_eq!(info.sha256.as_deref(), Some("ABCDEF"));

        // 老格式没有 sha256 也要能解析（否则老更新源会让检查直接失败）
        let old: UpdateInfo =
            serde_json::from_str(r#"{"version":"0.6.1","url":"https://x/y.exe"}"#).unwrap();
        assert!(old.sha256.is_none());
    }

    #[test]
    fn saved_password_requires_same_normalized_account() {
        assert!(same_saved_user(" 123@cmcc ", "123@ctcc"));
        assert!(same_saved_user("123", " 123 "));
        assert!(!same_saved_user("456@cmcc", "123"));
        assert!(!same_saved_user("123", ""));
        assert!(!same_saved_user("@cmcc", ""));
        assert!(!same_saved_user("", ""));
    }

    #[test]
    fn settings_operator_only_changes_saved_account() {
        assert_eq!(settings_operator("123@ctcc", "123", "YD"), Some(Operator::Dx));
        assert_eq!(settings_operator("123", "123@cmcc", "LT"), Some(Operator::Lt));
        assert_eq!(settings_operator("456@ctcc", "123", "DX"), None);
        assert_eq!(settings_operator("", "123", "DX"), None);
        assert_eq!(settings_operator("@ctcc", "", "DX"), None);
        assert_eq!(settings_operator("123", "123", "invalid"), None);
    }

    #[test]
    fn login_operator_explicit_selection_overrides_suffix() {
        assert_eq!(login_operator("123@cmcc", Some("DX"), Operator::Lt), Ok(Operator::Dx));
        assert_eq!(login_operator("123@ctcc", Some("default"), Operator::Yd), Ok(Operator::Campus));
        assert_eq!(login_operator("123@ctcc", None, Operator::Yd), Ok(Operator::Dx));
        assert_eq!(login_operator("123", None, Operator::Lt), Ok(Operator::Lt));
        assert!(login_operator("123@cmcc", Some("invalid"), Operator::Yd).is_err());
    }
}
