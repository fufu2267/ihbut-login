//! 校园网 Wi-Fi 巡查与自动连接。
//!
//! 查询顺序是**原生优先、`netsh` 兜底**：
//! - 关联状态、可用网络、已保存配置、发起连接都走 Windows WLAN API（毫秒级）；
//! - 原生接口不可用、多网卡或结果不足时，才回退 `netsh wlan`（要起进程，
//!   开机初期单是进程创建实测就要 2.4 秒）。
//!
//! 关联本身仍交给 Windows 处理，我们只负责「确认该不该动手 → 发现目标 →
//! 触发连接 → 等真正拿到地址」。
//!
//! # 解析原则
//! `netsh` 输出只认 ASCII 标记（`SSID`、`SSID 1 :`），不认中文标签（如「状态 : 已连接」），
//! 这样换任何系统语言都不会失效。
//!
//! 实测本机 `netsh` 输出是 UTF-8；若在 GBK 环境下，中文会变成替换字符，
//! 但 ASCII 结构仍然可解析，功能不受影响。

mod native;
mod netsh;

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub use native::{wlan_link, WlanLink};

/// 扫描轮数。开机时网卡可能还没扫完，多扫几轮。
const SCAN_ROUNDS: usize = 3;
/// 第一轮最多等多久。
///
/// 开机时 WLAN 服务刚起来，首次读取实测会超过一秒。这个值只是单轮上限，
/// 实际还会被 [`NATIVE_WAIT_TOTAL`] 截断；超出额度后转「先直连」，
/// 而不是起一个要 4 秒上下的 `netsh`。
const SCAN_WAIT_FIRST: Duration = Duration::from_millis(1200);
/// 后续轮次继续等**同一个**查询的预算。
///
/// 三轮（1200 + 650 + 650）加上两次 200ms 间隔，正好用满 [`NATIVE_WAIT_TOTAL`]，
/// 不必再加轮次。
const SCAN_WAIT_NEXT: Duration = Duration::from_millis(650);
/// 原生查询的累计等待上限。
///
/// **不要再调小这个值。** 0.8.40 试过降到 800ms，实测更慢，已回退：
///
/// | 预热时长 | 真实关联耗时（连接命令→已关联） | 样本 |
/// |---|---|---|
/// | 0ms（0.8.30，连扫描请求都不发） | 1976 / 2577ms | 两次 |
/// | 800ms（0.8.40，发了请求但不等完） | **3154ms** | 11-22 23:12 |
/// | 2500ms（0.8.39，等满额度） | **703ms** | 11-22 22:29 |
///
/// 机制解释：`WlanScan` 只是把请求排进驱动队列，扫描期间发出的 `WlanConnect`
/// 要排在这次扫描后面。0.8.40 只等 0.8 秒，正好撞上"扫描进行中"，所以比
/// 0.8.30 那种完全不发请求还慢。等满额度意味着扫描已经收尾，关联才能立刻选中目标。
///
/// 也就是说这 2.5 秒不是白等，它是关联的前置条件。
const NATIVE_WAIT_TOTAL: Duration = Duration::from_millis(2500);
/// 原生没给结论时的重试间隔。不能用 `netsh` 的 2 秒间隔：
/// 这里只是等后台那次查询结束，不是等驱动扫描。
const NATIVE_RETRY_GAP: Duration = Duration::from_millis(200);
/// 轮间等待：给驱动留出扫描时间，也避免"真的不在覆盖范围"变成高频轮询。
const SCAN_GAP: Duration = Duration::from_secs(2);
/// 关联后的轮询间隔。
const ASSOC_POLL: Duration = Duration::from_millis(600);

/// 一次列表都没读到时，"先直连"这条路允许花多久。
///
/// 为什么值得先直连：冷启动时 `netsh wlan show networks` 自己要 4.4 秒
/// （2026-11-22 21:48 实测 4410ms），而"没有 BSS 列表也直接 WlanConnect"的
/// 关联只要 2~2.6 秒（0.8.30 实测 1976/2577ms）。先直连能省 2~4 秒。
///
/// 代价要认：真的不在覆盖范围时，这 8 秒是白试的，之后还要回到 netsh，
/// 最坏比原来多花约 8 秒。用 8 秒而不是 20 秒，是因为它已经把"关联慢"
/// 这种正常情况全覆盖了，再长就只是把"不在范围"的代价放大。
const DIRECT_CONNECT_BUDGET: Duration = Duration::from_secs(8);

/// 每次巡查的序号，只用于把同一次调用的日志串起来，也用来判断
/// 原生查询结果是否还属于本次巡查。
static SCAN_SEQ: AtomicU32 = AtomicU32::new(0);

fn next_scan_seq() -> u32 {
    SCAN_SEQ.fetch_add(1, Ordering::Relaxed) + 1
}

fn sleep_until(duration: Duration, deadline: Instant) {
    std::thread::sleep(duration.min(deadline.saturating_duration_since(Instant::now())));
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WifiOutcome {
    /// 本来就连着目标网络
    AlreadyOnTarget,
    /// 本次连上了
    Connected,
    /// 扫描不到目标
    NotVisible,
    /// 没有保存的配置文件，无法自动连
    NoProfile,
    /// 关联超时
    Timeout,
    /// 未配置目标 SSID
    NoTarget,
    /// 当前连着别的网络（手机热点、别的 Wi-Fi）：**绝不切换**
    OtherNetwork,
    /// 读不到当前无线状态，无法确认是否可以安全切换
    UnknownState,
    /// 读取系统无线信息失败（**不是**"目标不存在"），下次可以重试
    QueryFailed,
    /// 发起连接的命令没有被系统接受
    ConnectFailed,
}

impl WifiOutcome {
    pub fn ok(self) -> bool {
        matches!(self, Self::AlreadyOnTarget | Self::Connected)
    }
}

/// 当前无线关联状态的三种取值。
#[derive(Debug, Clone, PartialEq, Eq)]
enum SsidState {
    /// 已关联到某个网络
    On(String),
    /// 确认没有关联（单接口且明确断开）
    Off,
    /// 查询失败（原生与 netsh 都没给出结论），不能据此判断
    Unknown,
}

impl SsidState {
    /// 日志用的简短描述，不含 MAC / 接口名等无关细节
    fn describe(&self) -> String {
        match self {
            SsidState::On(s) => format!("已连接 {}", s),
            SsidState::Off => "未连接".to_string(),
            SsidState::Unknown => "读取失败".to_string(),
        }
    }
}

/// 当前已关联的 SSID；没关联任何无线时为 `None`。
///
/// 注意：`None` 同时包含"确实没连"和"读不到状态"两种情况。需要在安全判断里
/// 区分时用内部的 `SsidState`，不要让调用方拿 `None` 猜。
pub fn current_ssid(timeout: Duration) -> Option<String> {
    match ssid_state_until(Instant::now() + timeout) {
        SsidState::On(s) => Some(s),
        _ => None,
    }
}

/// 关联状态：原生优先，判断不了再用 netsh。
///
/// 过渡态直接当 `Unknown` 返回，不再回退 netsh：系统已经明确回答"正在连接"，
/// netsh 只会给出同样的结论，却要多起一个进程（开机时可能 5 秒）。
fn ssid_state_until(deadline: Instant) -> SsidState {
    match native_verdict(&native::identify(deadline)) {
        Some(state) => state,
        None => netsh_state_with_retry(deadline),
    }
}

/// 原生结论怎么用：`None` 表示"没查成，必须问 netsh"。
fn native_verdict(state: &native::NativeState) -> Option<SsidState> {
    match state {
        native::NativeState::Disconnected => Some(SsidState::Off),
        native::NativeState::Connected { ssid, .. } => Some(SsidState::On(ssid.clone())),
        // 过渡态：结论就是"现在判断不了"，但没必要再花几秒去起 netsh
        native::NativeState::Transitional => Some(SsidState::Unknown),
        native::NativeState::Unknown => None,
    }
}

/// 入口处额外区分"结论来自哪条路径"，只为了日志能自证。
fn entry_state(deadline: Instant) -> (SsidState, bool) {
    match native_verdict(&native::identify(deadline)) {
        Some(state) => (state, true),
        None => (netsh_state_with_retry(deadline), false),
    }
}

/// 用 `netsh` 查关联状态；读不到时重试一次，仍失败才认定为 `Unknown`。
///
/// 开机初期 WLAN AutoConfig 还没起完，`netsh` 可能超时一次。一次失败就当作
/// "没连"，会让我们以为可以自由切网——那正好是最不该发生的事。
fn netsh_state_with_retry(deadline: Instant) -> SsidState {
    match netsh_state_until(deadline) {
        SsidState::Unknown => {
            let pause = Duration::from_millis(400);
            if Instant::now() + pause >= deadline {
                return SsidState::Unknown;
            }
            std::thread::sleep(pause);
            netsh_state_until(deadline)
        }
        state => state,
    }
}

fn netsh_state_until(deadline: Instant) -> SsidState {
    match netsh::run(&["wlan", "show", "interfaces"], deadline).0 {
        Ok(text) => classify_ssid_state(&text),
        Err(_) => SsidState::Unknown,
    }
}

fn classify_ssid_state(text: &str) -> SsidState {
    match classify_interfaces(text) {
        WlanLink::Disconnected => SsidState::Off,
        WlanLink::Connected => netsh::parse_current_ssid(text)
            .map(SsidState::On)
            .unwrap_or(SsidState::Unknown),
        _ => SsidState::Unknown,
    }
}

fn classify_interfaces(text: &str) -> WlanLink {
    let mut interfaces = 0;
    let mut states: Vec<&str> = Vec::new();
    let mut has_ssid = false;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        // 有 SSID 行就说明已经关联，绝不能据此判断"可以自由切网"。
        if key.eq_ignore_ascii_case("SSID") && !value.is_empty() {
            has_ssid = true;
        }
        if key.eq_ignore_ascii_case("GUID") && !value.is_empty() {
            interfaces += 1;
        }
        if key.eq_ignore_ascii_case("State") || key == "状态" {
            states.push(value);
        }
    }
    if interfaces == 0 {
        return WlanLink::NoInterface;
    }
    if interfaces > 1 {
        return WlanLink::Multiple;
    }
    if has_ssid {
        return WlanLink::Connected;
    }
    if states.len() != 1 {
        return WlanLink::Unsupported;
    }
    let s = states[0];
    if s.eq_ignore_ascii_case("disconnected") || s == "已断开连接" || s == "已断开" {
        WlanLink::Disconnected
    } else {
        WlanLink::Unsupported
    }
}

/// 到门户的地址状态。分开三种是为了让日志能说清"到底缺哪一步"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpState {
    /// 无线网卡自己有可用地址，且到门户有路由
    Ready,
    /// 还没有到门户的源地址（DHCP 未完成 / 没有路由）
    NoRoute,
    /// 路由地址可用，但它不属于无线网卡（可能来自有线或 VPN）
    OtherInterface,
}

impl IpState {
    fn describe(self) -> &'static str {
        match self {
            IpState::Ready => "地址就绪",
            IpState::NoRoute => "尚无到门户的路由地址",
            IpState::OtherInterface => "地址不属于无线网卡（可能来自有线或 VPN）",
        }
    }
}

fn is_usable_ip(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_broadcast()
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && (ip.segments()[0] & 0xffc0) != 0xfe80
        }
        Err(_) => false,
    }
}

/// 无线侧是否已经就绪。
///
/// `local_ip_for(门户)` 看的是"路由选中的源地址"，多网卡 / VPN 时可能来自别的
/// 接口，不能代表无线网卡自己拿到了 DHCP。所以再问一次网卡：
/// 只有能确认"无线网卡没有地址"时才否决，判断不出来（没有无线网卡 / API 失败）
/// 就沿用原来的路由判断，不把"查不到"当成"没拿到"。
fn ip_state(portal_host: &str, deadline: Instant) -> IpState {
    let route_ok =
        crate::eportal::local_ip_for(portal_host).is_some_and(|ip| is_usable_ip(&ip));
    if !route_ok {
        return IpState::NoRoute;
    }
    match native::wlan_ipv4_ready(deadline) {
        Some(false) => IpState::OtherInterface,
        _ => IpState::Ready,
    }
}

/// 一轮扫描的结果。
///
/// `list` 为 `None` 表示**没读到**（命令失败/超时），`Some(空)` 表示真的读到了
/// 但列表为空。这两种以前都写成"0 个网络"，排查时无法区分。
struct ScanRound {
    list: Option<Vec<String>>,
    /// 系统给出的配置名（原生列表自带，为空表示没有配置）
    profile: String,
    err: Option<netsh::CmdError>,
    source: &'static str,
    trace: Option<netsh::CmdTrace>,
    found: bool,
    /// 原生这轮没给出结论的原因；`None` 表示原生正常返回了列表
    native_miss: Option<native::QueryMiss>,
    /// 原生这轮的阶段耗时；读失败时也有值，用来定位卡在哪一段
    native_trace: Option<native::ScanTrace>,
    /// 这一轮是不是**刷新后**读到的列表：只有它算"真的重新看过一遍"
    fresh: bool,
}

fn dedup_ssid(list: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    list.into_iter()
        .filter(|ssid| seen.insert(ssid.to_ascii_lowercase()))
        .collect()
}

impl ScanRound {
    fn budget(&self) -> String {
        match &self.trace {
            Some(trace) => format!("（命令预算 {}ms）", trace.budget_ms),
            None => String::new(),
        }
    }

    fn stage(&self) -> &'static str {
        match &self.trace {
            Some(trace) => trace.stage(),
            None => "原生接口无响应",
        }
    }

    /// 扫描结果的一行说明。
    ///
    /// 三种情况必须分开写：读到网络、读到但列表为空、根本没读到。
    /// 超时还要写明卡在哪一段：进程没结束和输出没收完是两种不同的故障。
    fn describe(&self, ms: u128) -> String {
        match (&self.list, self.err) {
            (Some(list), _) => {
                let names = if list.is_empty() {
                    "列表为空".to_string()
                } else {
                    list.join("、")
                };
                match &self.native_trace {
                    // 原生要写清"等了多久"和"查询本身花了多久"：两者差得远说明
                    // 结果是在上一次等待超时之后才送到的。
                    Some(trace) => format!(
                        "{} 个网络（{}），{}，本次等待 {}ms，查询 {}ms（{}{}）",
                        list.len(),
                        names,
                        self.source,
                        ms,
                        trace.total_ms,
                        trace.stages(),
                        if trace.late { "，超时后取得" } else { "" }
                    ),
                    None => format!(
                        "{} 个网络（{}），{}，耗时 {}ms{}",
                        list.len(),
                        names,
                        self.source,
                        ms,
                        self.budget()
                    ),
                }
            }
            (None, Some(netsh::CmdError::Timeout)) => format!(
                "未取到结果，命令超时（预算 {}ms），实际总耗时 {}ms，{}",
                self.trace.as_ref().map(|t| t.budget_ms).unwrap_or(0),
                ms,
                self.stage()
            ),
            (None, Some(err)) => format!(
                "未取到结果，{}，实际总耗时 {}ms{}",
                err.describe(),
                ms,
                self.budget()
            ),
            (None, None) => match self.native_miss {
                Some(miss) => {
                    let detail = match &self.native_trace {
                        Some(trace) => format!(
                            "，查询 {}ms（{}{}）",
                            trace.total_ms,
                            trace.stages(),
                            if trace.late { "，超时后取得" } else { "" }
                        ),
                        None => String::new(),
                    };
                    format!("未取到结果，{}，本次等待 {}ms{}", miss.describe(), ms, detail)
                }
                None => format!("未取到结果，耗时 {}ms", ms),
            },
        }
    }
}

/// 扫一轮：原生优先，`netsh` 只在原生明确不可用或等待额度用完时启用。
fn scan_round(
    target: &str,
    deadline: Instant,
    netsh_allowed: bool,
    seq: u32,
    wait: Duration,
) -> ScanRound {
    if !netsh_allowed {
        return match native::discover(target, seq, deadline, wait) {
            native::ScanOutcome::List { nets, trace } => {
                // 同一个 SSID 可能出现多条（同名的多个 BSS），只有带配置名的那条能直接拿去连接，
                // 所以先在命中项里挑一个带配置名的。
                let hit = nets
                    .iter()
                    .find(|n| n.ssid.eq_ignore_ascii_case(target) && !n.profile.is_empty())
                    .or_else(|| {
                        nets.iter()
                            .find(|n| n.ssid.eq_ignore_ascii_case(target))
                    })
                    .map(|n| (n.ssid.clone(), n.profile.clone()));
                let found = hit.is_some();
                let profile = hit.map(|(_, profile)| profile).unwrap_or_default();
                ScanRound {
                    list: Some(dedup_ssid(nets.into_iter().map(|n| n.ssid).collect())),
                    profile,
                    err: None,
                    source: trace.source(),
                    trace: None,
                    found,
                    native_miss: None,
                    fresh: trace.refresh,
                    native_trace: Some(trace),
                }
            }
            native::ScanOutcome::Miss { miss, trace } => ScanRound {
                list: None,
                profile: String::new(),
                err: None,
                source: "原生",
                trace: None,
                found: false,
                native_miss: Some(miss),
                fresh: false,
                native_trace: trace,
            },
        };
    }
    let (list, err, trace) = netsh::scan(deadline);
    let found = err.is_none() && list.iter().any(|s| s.eq_ignore_ascii_case(target));
    ScanRound {
        list: if err.is_none() { Some(dedup_ssid(list)) } else { None },
        profile: String::new(),
        err,
        source: "netsh",
        trace: Some(trace),
        found,
        native_miss: None,
        fresh: false,
        native_trace: None,
    }
}

/// 扫描没找到目标时，下一步该怎么办。
#[derive(Debug, PartialEq, Eq)]
enum NoSight {
    /// 真的读到过列表且里面没有目标：附近没有，别再试
    NotVisible,
    /// 一次列表都没读到（查询失败）：不知道在不在，有配置就该试一次
    UnknownTryConnect,
}

fn decide_when_not_found(saw_list: bool) -> NoSight {
    if saw_list {
        NoSight::NotVisible
    } else {
        NoSight::UnknownTryConnect
    }
}

/// 扫描失败后是否还要等两秒再试下一轮。
///
/// 命令超时意味着已经在一个卡住的调用上耗掉了整份预算，再等两秒只会继续拉长
/// 开机时间；而"命令成功但没扫到目标"仍要保留原来的等待，给驱动留出扫描时间，
/// 也避免把"真的不在覆盖范围"变成高频轮询。其余失败原因同样维持原策略。
fn wait_before_next_scan(err: Option<netsh::CmdError>) -> bool {
    !matches!(err, Some(netsh::CmdError::Timeout))
}

/// 目标 SSID 对应的配置名。`Ok(None)` 才是"系统里真的没有配置"。
fn profile_name_until(
    target: &str,
    deadline: Instant,
) -> Result<Option<String>, netsh::CmdError> {
    if let Some(names) = native::profile_names(deadline) {
        return Ok(names
            .into_iter()
            .find(|name| name.eq_ignore_ascii_case(target)));
    }
    let (result, _) = netsh::run(&["wlan", "show", "profiles"], deadline);
    let text = result?;
    Ok(netsh::parse_profile_exists(&text, target).then(|| target.to_string()))
}

/// 发起连接：原生优先（接口由 GUID 明确指定），失败再回退 `netsh`。
fn connect_until(profile: &str, target: &str, deadline: Instant) -> Result<(), netsh::CmdError> {
    if native::connect_profile(profile, deadline) {
        crate::logx::write("WIFI", "连接请求已提交（原生接口）");
        return Ok(());
    }
    crate::logx::write("WIFI", "原生连接请求未被接受，回退 netsh");
    let (result, _) = netsh::run(
        &[
            "wlan",
            "connect",
            &format!("name={}", profile),
            &format!("ssid={}", target),
        ],
        deadline,
    );
    result.map(|_| ())
}

/// 巡查并连接到目标 SSID，直到系统到门户的路由具有有效地址或超时。
///
/// 返回 `(结果, 本轮耗时)`。若本来就连着目标，耗时为整个检查过程的耗时。
pub fn ensure_connected(
    target_ssid: &str,
    portal_host: &str,
    timeout: Duration,
) -> (WifiOutcome, u128) {
    let started = Instant::now();
    let elapsed = || started.elapsed().as_millis();
    let deadline = started + timeout;

    let target = target_ssid.trim();
    if target.is_empty() {
        crate::logx::write("WIFI", "未配置目标 SSID，跳过无线检查");
        return (WifiOutcome::NoTarget, 0);
    }
    // 预算已经用完就别再问系统状态了：这一次调用也只会超时，
    // 结论仍然是"没时间做完"，如实返回 Timeout。
    if Instant::now() >= deadline {
        return (WifiOutcome::Timeout, elapsed());
    }

    // ---------- 1. 当前无线状态：先确认"该不该动手" ----------
    //
    // 这里的判断顺序是有意的：**只有确认"没有关联任何网络"才允许切换**。
    // 用户可能正连着手机 hotspot、家里的 Wi-Fi 或另一个校园网——那是他自己的
    // 选择，我们不能因为他"不在目标网络上"就把他踢下来。
    // 读不到状态时同样不动手：一次查询失败不代表"没连"。
    let check_started = Instant::now();
    let (state, via_native) = entry_state(deadline);
    let check_ms = check_started.elapsed().as_millis();
    let already_on_target = matches!(&state, SsidState::On(cur) if cur.eq_ignore_ascii_case(target));
    match &state {
        SsidState::On(cur) if !already_on_target => {
            crate::logx::write(
                "WIFI",
                &format!("当前连着 {}，不是 {}，不擅自切换", cur, target),
            );
            return (WifiOutcome::OtherNetwork, elapsed());
        }
        SsidState::Unknown => {
            crate::logx::write("WIFI", "读不到当前无线状态，不冒险切换");
            return (WifiOutcome::UnknownState, elapsed());
        }
        _ => {}
    }
    // 分段耗时：开机时这段检查最容易卡住，单独记一行才能定位"巡查前几秒"的去向
    crate::logx::write(
        "WIFI",
        &format!(
            "无线状态检查：{}（{}ms，{}）",
            state.describe(),
            check_ms,
            if via_native { "原生" } else { "netsh" }
        ),
    );
    if already_on_target {
        let ip = ip_state(portal_host, deadline);
        if ip == IpState::Ready {
            crate::logx::write("WIFI", "已关联目标，且无线网卡已有可用地址");
            return (WifiOutcome::AlreadyOnTarget, elapsed());
        }
        crate::logx::write(
            "WIFI",
            &format!("已关联目标，{}，继续等待", ip.describe()),
        );
    }

    if !already_on_target {
        let seq = next_scan_seq();
        let mut profile = String::new();
        crate::logx::write(
            "WIFI",
            &format!(
                "巡查 #{} 开始：目标 {}，预算 {:.1}s，剩余 {:.1}s",
                seq,
                target,
                timeout.as_secs_f64(),
                deadline.saturating_duration_since(Instant::now()).as_secs_f64()
            ),
        );
        // ---------- 2. 发现目标 ----------
        //
        // 正常路径是"扫描 → 拿到列表 → 连接"：扫描会把驱动的 BSS 列表填好，
        // `WlanConnect` 才能立刻选中目标（有列表时关联 631~755ms）。
        //
        // 0.8.30 的教训是双向的：完全跳过扫描（连请求都不发）会让驱动自己重新发现，
        // 关联从 724ms 涨到 1976/2577ms。所以扫描这一步不跳过。
        //
        // 只有额度 [`NATIVE_WAIT_TOTAL`] 用完才直连：那时扫描已经收尾，
        // 关联能立刻选中目标（11-22 22:29 实测 703ms）；提前直连会撞上"扫描进行中"，
        // 反而更慢（0.8.40 实测 3154ms，已回退）。
        // 直连的目的不是图快，是避免再去起那个要 4.4 秒的 `netsh`。
        let mut found = false;
        // 至少有一轮真的读到了列表，"看不见"才是结论；全部读失败只能说"没查成"
        let mut saw_list = false;
        // 是否允许这一轮起 `netsh` 进程：默认只用原生，只有原生接口明确不可用
        // 或直连也没成功时才放开（额度用完不再直接放开，改走直连）
        let mut netsh_allowed = false;
        // 是否真的"刷新后重新看过一遍"：只有它有资格说"附近没有这个网络"
        let mut fresh_listing = false;
        // 原生只在这段窗口内尝试：到点整体交给 netsh，不再一轮一轮续时间
        let native_deadline = deadline.min(Instant::now() + NATIVE_WAIT_TOTAL);
        for round in 1..=SCAN_ROUNDS {
            let native_left = native_deadline.saturating_duration_since(Instant::now());
            // 额度用完：这个查询已经等够了，跳出循环交给后面的「先直连」。
            // 不在这里放开 netsh —— 起 netsh 进程要 4.4 秒（11-22 21:48 实测 4410ms）。
            //
            // 注意：额度为 2500ms 时三轮正好用满、循环自然结束，这条分支通常走不到，
            // 保留它是为了额度被改动时行为仍然正确。而按 [`NATIVE_WAIT_TOTAL`] 的实测，
            // 这个额度**不该再调小**。
            if !netsh_allowed && native_left.is_zero() {
                crate::logx::write(
                    "WIFI",
                    &format!(
                        "原生等待额度用完（{}ms），不再等列表",
                        NATIVE_WAIT_TOTAL.as_millis()
                    ),
                );
                break;
            }
            // 每轮只拿"额度内还剩的时间"，避免最后一次等待越界
            let slice = if round == 1 {
                SCAN_WAIT_FIRST
            } else {
                SCAN_WAIT_NEXT
            };
            let wait = slice.min(native_left);
            let round_deadline = if netsh_allowed { deadline } else { native_deadline };
            let scan_started = Instant::now();
            let outcome = scan_round(target, round_deadline, netsh_allowed, seq, wait);
            let scan_ms = scan_started.elapsed().as_millis();
            if Instant::now() >= deadline {
                return (WifiOutcome::Timeout, elapsed());
            }
            crate::logx::write(
                "WIFI",
                &format!(
                    "第 {}/{} 轮扫描：{}",
                    round,
                    SCAN_ROUNDS,
                    outcome.describe(scan_ms)
                ),
            );
            if !outcome.profile.is_empty() {
                profile = outcome.profile.clone();
            }
            if outcome.found {
                found = true;
                break;
            }
            if outcome.list.is_some() {
                saw_list = true;
            }
            if outcome.fresh {
                fresh_listing = true;
            }
            // 明确不可用：额度还多也不必等，直接交给 netsh
            if let Some(miss) = outcome.native_miss {
                if miss.native_broken() && !netsh_allowed {
                    crate::logx::write(
                        "WIFI",
                        &format!("原生接口不可用（{}），改用 netsh", miss.describe()),
                    );
                    netsh_allowed = true;
                }
            }
            if round < SCAN_ROUNDS {
                if outcome.native_miss.is_some() && outcome.trace.is_none() {
                    // 本轮没起 netsh：只等后台那次查询结束，不用 2 秒的驱动间隔
                    sleep_until(NATIVE_RETRY_GAP, deadline);
                    if netsh_allowed {
                        crate::logx::write("WIFI", "下一轮改用 netsh 兜底");
                    } else {
                        crate::logx::write(
                            "WIFI",
                            &format!(
                                "继续等待同一次原生查询（已用 {}ms / 额度 {}ms）",
                                NATIVE_WAIT_TOTAL
                                    .saturating_sub(
                                        native_deadline.saturating_duration_since(Instant::now())
                                    )
                                    .as_millis(),
                                NATIVE_WAIT_TOTAL.as_millis()
                            ),
                        );
                    }
                } else if wait_before_next_scan(outcome.err) {
                    sleep_until(SCAN_GAP, deadline);
                } else {
                    crate::logx::write("WIFI", "上一轮是命令超时，跳过轮间等待直接重试");
                }
            }
        }

        // 一次列表都没读到：别急着起 netsh。冷启动时 `netsh wlan show networks`
        // 自己要 4.4 秒（2026-11-22 21:48 实测 4410ms），而"没有 BSS 列表也直连"
        // 的关联只要 2~2.6 秒。有已保存配置就先直连，失败再回到 netsh，
        // 这样"原生慢半秒"就不会被放大成"多花 4 秒"。
        if !found && !saw_list && Instant::now() < deadline {
            if let Ok(Some(name)) = profile_name_until(target, deadline) {
                profile = name;
                let direct_deadline = (Instant::now() + DIRECT_CONNECT_BUDGET).min(deadline);
                crate::logx::write(
                    "WIFI",
                    &format!(
                        "扫描没取到列表，改为先直连（预算 {}ms，不等 netsh）",
                        DIRECT_CONNECT_BUDGET.as_millis()
                    ),
                );
                let (outcome, ms) =
                    connect_and_wait(&profile, target, portal_host, direct_deadline, started);
                match outcome {
                    // 连上了、或者本来就连着目标：直接用这个结果
                    // 连着别的网络 / 读不到状态：绝不能为了"快"去动
                    WifiOutcome::Connected
                    | WifiOutcome::AlreadyOnTarget
                    | WifiOutcome::OtherNetwork
                    | WifiOutcome::UnknownState => return (outcome, ms),
                    _ => crate::logx::write(
                        "WIFI",
                        &format!("直连未成功（{:?}），回退 netsh 扫描", outcome),
                    ),
                }
            }
        }

        // 三轮都在等同一个查询、始终没轮到 netsh：补一次兜底扫描。
        // 只有"确实刷新过一遍且没看到目标"才算有结论；否则不能凭没读完的原生
        // 列表就报"附近没有校园网"。
        if !found && !netsh_allowed && !fresh_listing && Instant::now() < deadline {
            let scan_started = Instant::now();
            let outcome = scan_round(target, deadline, true, seq, Duration::ZERO);
            let scan_ms = scan_started.elapsed().as_millis();
            crate::logx::write(
                "WIFI",
                &format!("补充 netsh 扫描：{}", outcome.describe(scan_ms)),
            );
            if !outcome.profile.is_empty() {
                profile = outcome.profile;
            }
            if outcome.found {
                found = true;
            } else if outcome.list.is_some() {
                saw_list = true;
            }
        }

        if !found {
            match decide_when_not_found(saw_list) {
                NoSight::NotVisible => {
                    crate::logx::error(
                        "WIFI",
                        &format!(
                            "扫描 {} 轮仍未发现 {}，可能不在覆盖范围内",
                            SCAN_ROUNDS, target
                        ),
                    );
                    return (WifiOutcome::NotVisible, elapsed());
                }
                NoSight::UnknownTryConnect => {
                    // 三轮都没读到列表：这是查询失败，不是"附近没有校园网"。
                    //
                    // 2026-11-22 21:21 的冷启动就卡在这里：原生查询用了 2264ms
                    // 仍没返回、额度到点转 netsh，netsh 又卡满 5 秒超时，于是判定
                    // "无法判断附近是否有 iHBUT" 直接收工，而那时系统里配置是好的。
                    // 上层把这种结果当"可重试"，但它只修一次无线，之后就只剩空等，
                    // 整整 88 秒后才报"网络不通"。
                    //
                    // 只要没读到列表，就不该拿"没看见"当结论。有配置就直接连：
                    // `WlanConnect` 会自己补一次发现（0.8.30 实测关联约 2.5 秒），
                    // 比空等 80 秒强得多；真不在范围里，这次连接也会在截止前失败。
                    crate::logx::error(
                        "WIFI",
                        &format!(
                            "扫描 {} 轮都没取到结果（查询失败），无法判断附近是否有 {}",
                            SCAN_ROUNDS, target
                        ),
                    );
                    crate::logx::write(
                        "WIFI",
                        "改为兜底：不凭这次查询下结论，只要有已保存配置就直接尝试连接",
                    );
                }
            }
        }

        // ---------- 3. 确认有保存的配置 ----------
        if profile.is_empty() {
            let prof_started = Instant::now();
            let saved = profile_name_until(target, deadline);
            let prof_ms = prof_started.elapsed().as_millis();
            if Instant::now() >= deadline {
                return (WifiOutcome::Timeout, elapsed());
            }
            match saved {
                Ok(Some(name)) => {
                    crate::logx::write(
                        "WIFI",
                        &format!("配置检查：有已保存配置 {}（{}ms）", name, prof_ms),
                    );
                    profile = name;
                }
                Ok(None) => {
                    crate::logx::write(
                        "WIFI",
                        &format!("配置检查：无已保存配置（{}ms）", prof_ms),
                    );
                    crate::logx::error(
                        "WIFI",
                        &format!(
                            "系统里没有 {} 的已保存配置，无法自动连接（请先在系统设置里手动连一次）",
                            target
                        ),
                    );
                    return (WifiOutcome::NoProfile, elapsed());
                }
                Err(err) => {
                    // 查不到配置 ≠ 没有配置：这是可重试的查询失败
                    crate::logx::error(
                        "WIFI",
                        &format!("配置检查失败：{}（{}ms）", err.describe(), prof_ms),
                    );
                    return (WifiOutcome::QueryFailed, elapsed());
                }
            }
        } else {
            crate::logx::write(
                "WIFI",
                &format!("配置检查：已有配置名 {}，跳过单独查询", profile),
            );
        }

        // ---------- 4. 发起连接，并等到地址 ----------
        //
        // 扫描 + 查配置可能花掉几秒，这段时间里用户（或 Windows 自动连接）
        // 完全可能刚连上别的网络。`connect_and_wait` 动手前会再确认一次。
        return connect_and_wait(&profile, target, portal_host, deadline, started);
    }

    // 本来就已关联目标：只差地址
    wait_for_address(target, portal_host, deadline, true, started)
}

/// 发起连接并等到网卡拿到地址。`deadline` 同时约束连接命令与等待。
fn connect_and_wait(
    profile: &str,
    target: &str,
    portal_host: &str,
    deadline: Instant,
    started: Instant,
) -> (WifiOutcome, u128) {
    let elapsed = || started.elapsed().as_millis();
    let mut joined_meanwhile = false;
    match ssid_state_until(deadline) {
        SsidState::On(cur) if !cur.eq_ignore_ascii_case(target) => {
            crate::logx::write("WIFI", &format!("连接前发现已连上 {}，放弃切换", cur));
            return (WifiOutcome::OtherNetwork, elapsed());
        }
        SsidState::On(_) => {
            // Windows 自己已经连上了：再发一次连接请求反而会打断正在进行的关联
            crate::logx::write("WIFI", "连接前复查：已在目标网络，跳过重复连接，直接等地址");
            joined_meanwhile = true;
        }
        SsidState::Unknown => {
            return (WifiOutcome::UnknownState, elapsed());
        }
        SsidState::Off => {}
    }
    if !joined_meanwhile {
        crate::logx::write("WIFI", &format!("发起连接 {}（配置 {}）", target, profile));
        let conn_started = Instant::now();
        if let Err(err) = connect_until(profile, target, deadline) {
            crate::logx::error(
                "WIFI",
                &format!(
                    "发起连接失败：{}（{}ms）",
                    err.describe(),
                    conn_started.elapsed().as_millis()
                ),
            );
            return (WifiOutcome::ConnectFailed, elapsed());
        }
        crate::logx::write(
            "WIFI",
            &format!(
                "连接命令已执行（{}ms），等待关联…",
                conn_started.elapsed().as_millis()
            ),
        );
    }
    wait_for_address(target, portal_host, deadline, false, started)
}

/// 等关联成功、再等网卡拿到可用地址。
fn wait_for_address(
    target: &str,
    portal_host: &str,
    deadline: Instant,
    already_on_target: bool,
    started: Instant,
) -> (WifiOutcome, u128) {
    let elapsed = || started.elapsed().as_millis();
    let mut associated = already_on_target;
    let mut last_ip: Option<IpState> = None;
    while Instant::now() < deadline {
        sleep_until(ASSOC_POLL, deadline);
        let on_target = match ssid_state_until(deadline) {
            SsidState::On(cur) => cur.eq_ignore_ascii_case(target),
            _ => false,
        };
        if on_target {
            if !associated {
                associated = true;
                crate::logx::write(
                    "WIFI",
                    &format!("已关联 {}（{}ms），等待获取 IP…", target, elapsed()),
                );
            }
            let ip = ip_state(portal_host, deadline);
            if ip == IpState::Ready {
                let ms = elapsed();
                crate::logx::write(
                    "WIFI",
                    &format!("已关联且无线网卡地址可用，耗时 {}ms", ms),
                );
                return (
                    if already_on_target {
                        WifiOutcome::AlreadyOnTarget
                    } else {
                        WifiOutcome::Connected
                    },
                    ms,
                );
            }
            // 只在状态变化时记一行，避免每 600ms 刷屏
            if last_ip != Some(ip) {
                crate::logx::write(
                    "WIFI",
                    &format!("已关联，{}，继续等待", ip.describe()),
                );
                last_ip = Some(ip);
            }
        }
    }

    let ms = elapsed();
    if associated {
        crate::logx::error("WIFI", &format!("已关联但未拿到 IP，超时 {}ms", ms));
    } else {
        crate::logx::error("WIFI", &format!("连接超时，耗时 {}ms", ms));
    }
    (WifiOutcome::Timeout, ms)
}

/// 目标 SSID 是否在可见列表里（不重试，最多等一次列表刷新）。
///
/// 巡查模式用它回答"附近有没有校园网"：没有就直接退出，不必像开机那样
/// 白扫三轮、每轮两秒。
pub fn target_visible(target: &str, timeout: Duration) -> bool {
    let t = target.trim();
    if t.is_empty() {
        return false;
    }
    let deadline = Instant::now() + timeout;
    let seq = next_scan_seq();
    if let native::ScanOutcome::List { nets, .. } =
        native::discover(t, seq, deadline, SCAN_WAIT_FIRST)
    {
        return nets.iter().any(|n| n.ssid.eq_ignore_ascii_case(t));
    }
    let (list, _, _) = netsh::scan(deadline);
    list.iter().any(|s| s.eq_ignore_ascii_case(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 扫描预算的三个常量必须仍然拼成同一个整块。
    ///
    /// 这个值的取舍理由写在 [`NATIVE_WAIT_TOTAL`] 的注释里（0.8.30 / 0.8.40 两组
    /// 真机对照）。只改其中一个常量，轮次就会在额度用完前空转、或者提前直连，
    /// 两种都会让关联变慢——所以在这里锁住算术关系，而不是在文档里写一遍。
    #[test]
    fn scan_wait_rounds_add_up_to_the_frozen_budget() {
        assert_eq!(
            SCAN_WAIT_FIRST + SCAN_WAIT_NEXT * (SCAN_ROUNDS as u32 - 1),
            NATIVE_WAIT_TOTAL,
            "三轮预算必须正好等于总预算；改任何一个都要同步改注释里的真机数据"
        );
        assert_eq!(NATIVE_WAIT_TOTAL, Duration::from_millis(2500));
    }

    #[test]
    fn not_found_decision_depends_on_whether_a_list_was_ever_read() {
        // 读到过列表且没有目标 = 附近真的没有；一次都没读到 = 查询失败，不能下结论。
        assert_eq!(decide_when_not_found(true), NoSight::NotVisible);
        assert_eq!(decide_when_not_found(false), NoSight::UnknownTryConnect);
    }

    #[test]
    fn dedup_ssid_preserves_order_and_first_spelling() {
        assert_eq!(
            dedup_ssid(vec!["iHBUT".into(), "iHBUT".into(), "X".into()]),
            vec!["iHBUT", "X"]
        );
        assert_eq!(
            dedup_ssid(vec!["iHBUT".into(), "ihbut".into(), "X".into()]),
            vec!["iHBUT", "X"]
        );
        assert!(dedup_ssid(Vec::new()).is_empty());
    }

    #[test]
    fn early_connect_requires_explicit_single_disconnected_interface() {
        assert_eq!(
            classify_interfaces("GUID : abc\nState : disconnected"),
            WlanLink::Disconnected
        );
        assert_eq!(
            classify_interfaces(
                "系统上有 1 个接口:\n    名称 : WLAN\n    GUID : abc\n    状态 : 已断开连接"
            ),
            WlanLink::Disconnected
        );
        // 真实的中文输出（已连接）：必须判成已关联，不能加速
        assert_eq!(
            classify_interfaces(
                "系统上有 1 个接口: \n\n    名称                   : WLAN\n    GUID                   : 085e76c3\n    状态                  : 已连接\n    SSID                   : iHBUT\n"
            ),
            WlanLink::Connected
        );
        for (text, want) in [
            ("", WlanLink::NoInterface),
            (
                "The Wireless AutoConfig Service is not running",
                WlanLink::NoInterface,
            ),
            ("GUID : abc", WlanLink::Unsupported),
            ("GUID : abc\nState : associating", WlanLink::Unsupported),
            (
                "GUID : abc\nState : disconnected\nSSID : hotspot",
                WlanLink::Connected,
            ),
            (
                "GUID : abc\nState : disconnected\nGUID : def\nState : disconnected",
                WlanLink::Multiple,
            ),
            (
                "GUID : abc\nState : disconnected\nState : connected",
                WlanLink::Unsupported,
            ),
            ("GUID : abc\n状态 : 正在连接", WlanLink::Unsupported),
            ("State : disconnected", WlanLink::NoInterface),
            ("GUID : abc\nZustand : getrennt", WlanLink::Unsupported),
        ] {
            assert_eq!(
                classify_interfaces(text),
                want,
                "unexpected verdict: {text}"
            );
        }
    }

    #[test]
    fn native_states_only_accelerate_disconnected_links() {
        use windows_sys::Win32::NetworkManagement::WiFi::*;
        for count in [0, 1, 2, 3] {
            for state in [
                wlan_interface_state_not_ready,
                wlan_interface_state_connected,
                wlan_interface_state_ad_hoc_network_formed,
                wlan_interface_state_disconnecting,
                wlan_interface_state_disconnected,
                wlan_interface_state_associating,
                wlan_interface_state_discovering,
                wlan_interface_state_authenticating,
                -1,
                99,
            ] {
                let result = native::classify_wlan_state(&vec![state; count]);
                // 「全部断开」才是可以放心重连的信号，单个接口和多个接口同样成立
                assert_eq!(
                    result.is_disconnected(),
                    count > 0 && state == wlan_interface_state_disconnected
                );
                if count == 0 {
                    assert_eq!(result, WlanLink::NoInterface);
                } else if state == wlan_interface_state_connected {
                    assert_eq!(result, WlanLink::Connected);
                } else if state == wlan_interface_state_disconnected {
                    assert_eq!(result, WlanLink::Disconnected);
                } else if count == 1 {
                    assert_eq!(result, WlanLink::Unsupported);
                } else {
                    assert_eq!(result, WlanLink::Multiple);
                }
            }
        }
        assert_eq!(native::classify_wlan_state(&[]), WlanLink::NoInterface);
    }

    #[test]
    fn multiple_interfaces_follow_the_connected_one() {
        use windows_sys::Win32::NetworkManagement::WiFi::*;
        // AIC8800D80 现场：两个接口，一个连着 iHBUT、一个没连。
        // 连着的时候不能判成“可以自由切网”；两个都断开时反倒要允许重连。
        assert_eq!(
            native::classify_wlan_state(&[
                wlan_interface_state_disconnected,
                wlan_interface_state_connected
            ]),
            WlanLink::Connected
        );
        assert_eq!(
            native::classify_wlan_state(&[
                wlan_interface_state_connected,
                wlan_interface_state_disconnected
            ]),
            WlanLink::Connected
        );
        assert_eq!(
            native::classify_wlan_state(&[
                wlan_interface_state_disconnected,
                wlan_interface_state_disconnected
            ]),
            WlanLink::Disconnected
        );
        // 一个断开、一个正在关联：说不好结果，保持原来的“别动”策略
        assert_eq!(
            native::classify_wlan_state(&[
                wlan_interface_state_disconnected,
                wlan_interface_state_associating
            ]),
            WlanLink::Multiple
        );
    }

    #[test]
    fn ssid_state_describes_without_private_details() {
        // 分段耗时日志会用这段文字，固定下来免得排查时对不上号
        assert_eq!(SsidState::On("iHBUT".into()).describe(), "已连接 iHBUT");
        assert_eq!(SsidState::Off.describe(), "未连接");
        assert_eq!(SsidState::Unknown.describe(), "读取失败");
    }

    #[test]
    fn missing_ssid_is_not_proof_of_disconnection() {
        for text in [
            "",
            "Access is denied",
            "The Wireless AutoConfig Service is not running",
            "需要位置权限",
            "GUID : abc",
            "GUID : abc\nState : associating",
            "GUID : abc\nState : connected",
            "GUID : abc\nZustand : getrennt",
            "GUID : abc\nState : disconnected\nGUID : def\nState : disconnected",
            "GUID : abc\nSSID : hotspot\nGUID : def\nState : disconnected",
        ] {
            assert_eq!(classify_ssid_state(text), SsidState::Unknown, "{text}");
        }
        assert_eq!(
            classify_ssid_state("GUID : abc\nState : disconnected"),
            SsidState::Off
        );
        assert_eq!(
            classify_ssid_state("GUID : abc\n状态 : 已断开连接"),
            SsidState::Off
        );
        assert_eq!(
            classify_ssid_state("GUID : abc\nState : disconnected\nSSID : hotspot"),
            SsidState::On("hotspot".into())
        );
    }

    #[test]
    fn ip_state_separates_missing_route_from_foreign_address() {
        // 三种状态必须给不同的文案，否则"为什么一直等"永远查不清
        assert_eq!(IpState::Ready.describe(), "地址就绪");
        assert_eq!(IpState::NoRoute.describe(), "尚无到门户的路由地址");
        assert!(IpState::OtherInterface.describe().contains("不属于无线网卡"));
        assert_ne!(IpState::NoRoute, IpState::OtherInterface);
    }

    #[test]
    fn native_verdict_only_defers_when_query_failed() {
        use native::NativeState;
        assert_eq!(
            native_verdict(&NativeState::Disconnected),
            Some(SsidState::Off)
        );
        assert_eq!(
            native_verdict(&NativeState::Connected {
                ssid: "iHBUT".into(),
                profile: "iHBUT".into()
            }),
            Some(SsidState::On("iHBUT".into()))
        );
        // 过渡态：可以给出"判断不了"，但不能再花几秒去起 netsh
        assert_eq!(
            native_verdict(&NativeState::Transitional),
            Some(SsidState::Unknown)
        );
        // 只有真正没查成才交给 netsh
        assert_eq!(native_verdict(&NativeState::Unknown), None);
    }

    #[test]
    fn native_query_zero_budget_and_busy_do_not_start_work() {
        static IDLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
        assert_eq!(
            native::bounded_query(
                &IDLE,
                Duration::ZERO,
                WlanLink::QueryFailed,
                || panic!("预算耗尽不应查询")
            ),
            WlanLink::QueryFailed
        );
        assert!(!IDLE.load(Ordering::Acquire));
        assert_eq!(
            native::bounded_query(
                &BUSY,
                Duration::from_secs(1),
                WlanLink::QueryFailed,
                || panic!("忙时不应查询")
            ),
            WlanLink::QueryFailed
        );
        assert!(BUSY.load(Ordering::Acquire));
    }

    #[test]
    fn native_timeout_keeps_guard_and_discards_late_result() {
        static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let caller = std::thread::spawn(move || {
            native::bounded_query(
                &BUSY,
                Duration::from_millis(300),
                WlanLink::QueryFailed,
                move || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    WlanLink::Disconnected
                },
            )
        });
        started_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let started = Instant::now();
        assert_eq!(caller.join().unwrap(), WlanLink::QueryFailed);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(BUSY.load(Ordering::Acquire));
        for _ in 0..20 {
            assert_eq!(
                native::bounded_query(
                    &BUSY,
                    Duration::from_secs(1),
                    WlanLink::QueryFailed,
                    || panic!("不得积累工作线程")
                ),
                WlanLink::QueryFailed
            );
        }
        release_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while BUSY.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "查询结束应释放 guard");
            std::thread::yield_now();
        }
        assert_eq!(
            native::bounded_query(
                &BUSY,
                Duration::from_secs(2),
                WlanLink::QueryFailed,
                || WlanLink::Connected
            ),
            WlanLink::Connected
        );
    }

    #[test]
    fn parses_chinese_windows_output() {
        assert_eq!(
            netsh::parse_current_ssid("状态 : 已连接\n AP BSSID : aa:bb:cc\n SSID : 校园网:测试\n"),
            Some("校园网:测试".into())
        );
        assert_eq!(netsh::parse_current_ssid("SSID : \nBSSID : aa:bb"), None);
        assert_eq!(
            netsh::parse_visible_ssids("接口名称 : WLAN\nSSID 1 : iHBUT\n BSSID 1 : aa:bb\nSSID 2 : 校园网\nSSID x : 忽略\nSSID 3 : \n"),
            vec!["iHBUT", "校园网"]
        );
        assert!(netsh::parse_profile_exists("所有用户配置文件 : iHBUT", "IHBUT"));
        assert!(!netsh::parse_profile_exists("所有用户配置文件 : iHBUT-2", "iHBUT"));
    }

    #[test]
    fn rejects_unusable_addresses() {
        for ip in [
            "",
            "invalid",
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.2",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_usable_ip(ip), "{}", ip);
        }
        for ip in ["10.1.2.3", "192.168.1.2", "2001:db8::1"] {
            assert!(is_usable_ip(ip), "{}", ip);
        }
    }

    // 复用测试程序充当短本地子进程，不运行 netsh 或真实连接。
    #[test]
    fn command_child() {
        match std::env::var("WIFI_TEST_CHILD").as_deref() {
            Ok("hang") => std::thread::sleep(Duration::from_secs(10)),
            Ok("failure") => {
                println!("GUID : abc\nState : disconnected");
                std::process::exit(1);
            }
            Ok("flood") => {
                use std::io::Write;
                let buf = [b'x'; 8192];
                for _ in 0..256 {
                    std::io::stdout().write_all(&buf).unwrap();
                    std::io::stderr().write_all(&buf).unwrap();
                }
            }
            _ => {}
        }
    }

    fn child_command(mode: &str) -> std::process::Command {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "wifi::tests::command_child", "--nocapture"])
            .env("WIFI_TEST_CHILD", mode);
        command
    }

    #[test]
    fn command_failure_rejects_even_plausible_stdout() {
        assert_eq!(
            netsh::command_output(
                child_command("failure"),
                Instant::now() + Duration::from_secs(5),
            ),
            Err(netsh::CmdError::Exit(1))
        );
    }

    #[test]
    fn command_timeout_reaps_child() {
        let started = Instant::now();
        assert_eq!(
            netsh::command_output(child_command("hang"), started + Duration::from_millis(150)),
            Err(netsh::CmdError::Timeout)
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn command_drains_both_pipes_and_caps_output() {
        // 这个用例要往两路管道灌 2MB，机器忙（并行跑全部测试）时 3 秒会偶发超时；
        // 它验证的是"排空 + 截断"，不是速度，所以给足预算。
        let bytes = netsh::command_output(
            child_command("flood"),
            Instant::now() + Duration::from_secs(15),
        )
        .unwrap();
        assert_eq!(bytes.len(), netsh::MAX_OUTPUT);
        assert!(bytes.iter().filter(|&&b| b == b'x').count() > netsh::MAX_OUTPUT / 2);
    }

    #[test]
    fn expired_deadline_does_not_spawn() {
        assert_eq!(
            netsh::command_output(
                std::process::Command::new("__不存在的程序__"),
                Instant::now()
            ),
            Err(netsh::CmdError::Timeout)
        );
    }

    /// 构造一份"预算固定"的轨迹，用于检查日志文案。
    fn trace_with_budget(budget_ms: u128) -> netsh::CmdTrace {
        netsh::CmdTrace {
            budget_ms,
            ..netsh::CmdTrace::default()
        }
    }

    fn round_with(
        list: Option<Vec<&str>>,
        err: Option<netsh::CmdError>,
        trace: Option<netsh::CmdTrace>,
    ) -> ScanRound {
        ScanRound {
            list: list.map(|l| l.into_iter().map(str::to_string).collect()),
            profile: String::new(),
            err,
            source: if trace.is_some() { "netsh" } else { "原生" },
            trace,
            found: false,
            native_miss: None,
            native_trace: None,
            fresh: false,
        }
    }

    #[test]
    fn scan_description_separates_empty_from_failure() {
        // 这三种以前都写成"0 个网络"，排查时无法区分
        let empty = round_with(Some(vec![]), None, None).describe(8);
        assert!(empty.contains("0 个网络"), "{empty}");
        assert!(empty.contains("列表为空"), "空列表必须标明真的读到了：{empty}");
        assert!(empty.contains("原生"), "要写明结论来自哪条路径：{empty}");

        let budget = trace_with_budget(5000);
        let timeout = round_with(None, Some(netsh::CmdError::Timeout), Some(budget.clone()))
            .describe(5991);
        assert!(timeout.contains("超时"), "超时必须写明超时：{timeout}");
        assert!(
            timeout.contains("预算 5000ms"),
            "超时行要写明实际可用预算：{timeout}"
        );
        assert!(
            timeout.contains("实际总耗时 5991ms"),
            "超时行要写明实际总耗时，不能把预算当成上限：{timeout}"
        );
        assert!(
            timeout.contains("进程未结束、输出未读完"),
            "超时行要写明卡在哪一段：{timeout}"
        );

        let exit = round_with(None, Some(netsh::CmdError::Exit(1)), Some(budget.clone()))
            .describe(120);
        assert!(exit.contains("退出码 1"), "非零退出码要保留：{exit}");

        let spawn = round_with(None, Some(netsh::CmdError::Spawn), Some(budget.clone()))
            .describe(3);
        assert!(spawn.contains("无法启动"), "进程起不来要保留：{spawn}");

        let one = round_with(Some(vec!["iHBUT"]), None, Some(budget)).describe(87);
        assert!(one.contains("1 个网络（iHBUT）"), "{one}");
        assert!(one.contains("命令预算 5000ms"), "{one}");
    }

    #[test]
    fn native_miss_distinguishes_wait_from_fallback() {
        // 后台还在跑（Busy/Timeout）时不该立刻起 netsh：那会排到同一个 WLAN
        // 请求队列后面，实测要 5 秒。只有明确不可用才值得马上换路。
        assert!(!native::QueryMiss::Busy.native_broken());
        assert!(!native::QueryMiss::Timeout.native_broken());
        assert!(native::QueryMiss::Unavailable.native_broken());
        assert!(native::QueryMiss::SpawnFailed.native_broken());
        // 每种原因都要有能直接写进日志的说法，不能笼统写"失败"
        for (miss, want) in [
            (native::QueryMiss::Busy, "上一次原生查询仍未结束"),
            (native::QueryMiss::Timeout, "超出本次预算"),
            (native::QueryMiss::Unavailable, "原生接口不可用"),
            (native::QueryMiss::SpawnFailed, "无法创建原生查询线程"),
        ] {
            assert!(miss.describe().contains(want), "{miss:?}");
        }
    }

    #[test]
    fn native_miss_round_leaves_fallback_decision_to_caller() {
        let round = ScanRound {
            list: None,
            profile: String::new(),
            err: None,
            source: "原生",
            trace: None,
            found: false,
            native_miss: Some(native::QueryMiss::Timeout),
            native_trace: None,
            fresh: false,
        };
        let line = round.describe(1502);
        assert!(line.contains("超出本次预算"), "{line}");
        assert!(line.contains("1502ms"), "{line}");
        // 放不放开 netsh 由调用方按累计上限决定，扫描行不能替它下"稍后重试原生"的结论
        assert!(!line.contains("netsh"), "扫描行不该再提 netsh：{line}");
    }

    #[test]
    fn native_round_reports_stage_timings_and_late_result() {
        let trace = native::ScanTrace {
            handle_ms: 2,
            iface_ms: 1,
            trigger_ms: Some(12),
            read_ms: 810,
            total_ms: 825,
            refresh: true,
            late: true,
        };
        assert_eq!(trace.source(), "原生·刷新");
        assert_eq!(
            trace.stages(),
            "句柄 2ms / 接口 1ms / 请求扫描 12ms / 读列表 810ms"
        );
        let round = ScanRound {
            list: Some(vec!["iHBUT".into()]),
            profile: "iHBUT".into(),
            err: None,
            source: trace.source(),
            trace: None,
            found: true,
            native_miss: None,
            native_trace: Some(trace),
            fresh: true,
        };
        let line = round.describe(120);
        assert!(line.contains("原生·刷新"), "{line}");
        assert!(line.contains("本次等待 120ms"), "{line}");
        assert!(line.contains("查询 825ms"), "{line}");
        assert!(line.contains("读列表 810ms"), "{line}");
        assert!(line.contains("超时后取得"), "迟到结果必须标明：{line}");
        // 缓存命中时不该出现"请求扫描"这一段
        let cached = native::ScanTrace {
            trigger_ms: None,
            refresh: false,
            ..trace
        };
        assert_eq!(cached.source(), "原生·缓存");
        assert!(!cached.stages().contains("请求扫描"), "{}", cached.stages());
    }

    #[test]
    fn only_timeout_skips_between_scan_wait() {
        // 超时已经耗掉整份预算，再等两秒只会拖长开机
        assert!(!wait_before_next_scan(Some(netsh::CmdError::Timeout)));
        // 其余情况保持原策略：给驱动留扫描时间，也不做高频轮询
        for err in [
            None,
            Some(netsh::CmdError::Exit(1)),
            Some(netsh::CmdError::Spawn),
            Some(netsh::CmdError::Read),
        ] {
            assert!(wait_before_next_scan(err), "{err:?} 不该跳过等待");
        }
    }

    #[test]
    fn timeout_trace_records_stage_kill_and_reap() {
        let started = Instant::now();
        let (result, trace) = netsh::command_output_traced(
            child_command("hang"),
            started + Duration::from_millis(200),
        );
        assert_eq!(result, Err(netsh::CmdError::Timeout));
        assert!(trace.pid.is_some(), "起过的进程必须留下 PID");
        assert!(!trace.exited, "仍在运行的子进程不能被当成已结束");
        assert!(!trace.fully_read, "挂起的子进程不该有已读完的输出");
        assert_eq!(trace.stage(), "进程未结束、输出未读完");
        assert!(trace.kill.is_some(), "超时后必须记录终止耗时与结果");
        assert!(trace.reap.is_some(), "超时后必须记录回收耗时与结果");
        assert!(trace.spawn_ms <= trace.budget_ms);
        assert!(trace.detail().contains("pid"));
    }

    #[test]
    fn success_trace_records_exit_and_full_read() {
        let (result, trace) = netsh::command_output_traced(
            child_command("quiet"),
            Instant::now() + Duration::from_secs(20),
        );
        assert!(result.is_ok());
        assert!(trace.exited, "正常结束的调用应记为已退出");
        assert!(trace.fully_read, "两路输出都应记为已读完");
        assert!(trace.exit_ms.is_some());
        assert!(trace.drained_ms.is_some());
        assert!(trace.kill.is_none(), "成功的调用不该终止进程");
    }

    #[test]
    fn zero_timeout_never_runs_network_commands() {
        let (outcome, _) = ensure_connected("iHBUT", "invalid.invalid", Duration::ZERO);
        assert_eq!(outcome, WifiOutcome::Timeout);
    }

    #[test]
    fn empty_target_skips() {
        let (outcome, ms) = ensure_connected("   ", "172.16.54.18", Duration::from_secs(1));
        assert_eq!(outcome, WifiOutcome::NoTarget);
        assert_eq!(ms, 0);
    }
}
