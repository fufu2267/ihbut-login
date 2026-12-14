//! 原生 WLAN 接口。
//!
//! `netsh` 每次调用都要新建一个进程：开机初期实测光进程创建就要 2.4 秒，之后还
//! 可能收不到输出。WLAN API 问的是同一个系统服务，正常几毫秒，所以「读可用列表、
//! 读当前连接、读配置、发起连接」优先走这里；原生不可用或结果不足时才回退
//! `super::netsh`。
//!
//! 三条原则：
//! 1. 所有调用都有预算。系统 API 本身不可取消，所以查询放在独立线程里跑；`busy`
//!    只由工作线程释放，避免超时后堆积调用。
//! 2. 列表查询超时只放弃**等待**，不放弃查询：接收端留在 `SCAN_JOB` 里，下一次
//!    接着取同一个结果，迟到的列表仍然可用。
//! 3. 判断不了就返回 `None`，交给调用方走老路径。**不把"查不到"当成"没有"**。

use crate::logx;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Win32 列表条目的上限。`dwNumberOfItems` 由驱动填写，异常值（结构损坏/驱动缺陷）
/// 会导致 `Vec::with_capacity` OOM 或越界读；按实际场景 128 个网络绰绰有余。
const MAX_WIFI_ENTRIES: usize = 128;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IF_TYPE_IEEE80211, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::NetworkManagement::WiFi::{
    dot11_BSS_type_any, wlan_connection_mode_profile, wlan_interface_state_connected,
    wlan_interface_state_disconnected, wlan_intf_opcode_current_connection, WlanCloseHandle,
    WlanConnect, WlanEnumInterfaces, WlanFreeMemory, WlanGetAvailableNetworkList,
    WlanGetProfileList, WlanOpenHandle, WlanQueryInterface, WlanScan, DOT11_SSID,
    WLAN_AVAILABLE_NETWORK, WLAN_AVAILABLE_NETWORK_LIST, WLAN_CONNECTION_ATTRIBUTES,
    WLAN_CONNECTION_PARAMETERS, WLAN_INTERFACE_INFO_LIST, WLAN_INTERFACE_STATE,
    WLAN_PROFILE_INFO, WLAN_PROFILE_INFO_LIST,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

/// 启动前的关联状态查询预算。正常只要几毫秒，给到 400ms 足够；
/// 超时就当"没查成"，回退到 netsh 老路径，不额外拖慢。
pub(super) const STATE_BUDGET: Duration = Duration::from_millis(400);
/// 读列表 / 读配置 / 发起连接的预算。这些都是一次系统调用。
const QUERY_BUDGET: Duration = Duration::from_millis(400);
/// 查网卡地址的预算。`GetAdaptersAddresses` 在个别网卡挂起时会变慢。
const IP_BUDGET: Duration = Duration::from_millis(300);
/// 触发系统扫描后，等列表更新的轮询间隔。
const SCAN_POLL: Duration = Duration::from_millis(250);
/// 缓存里没有目标时，请求扫描并轮询列表的总预算。
const SCAN_REFRESH_WAIT: Duration = Duration::from_millis(1200);
/// 带刷新请求的列表查询预算：`WlanScan` 个别驱动上会卡住，给到 1 秒就够，
/// 再久说明驱动没响应，继续等也不会有结果。
const SCAN_TRIGGER_BUDGET: Duration = Duration::from_millis(1000);
/// 查询结果超过这个时长就不再采用：可能属于上一次巡查的过期快照。
const SCAN_RESULT_TTL: Duration = Duration::from_secs(8);

/// 无线接口的关联状态，只用于"能不能跳过连接前的等待"这一个判断。
/// 只有明确全部断开才加速，服务未就绪或查询失败时按老策略等。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WlanLink {
    /// 所有无线接口都明确处于断开状态（单接口机器同样适用）
    Disconnected,
    /// 至少有一个接口已关联（可能在等 IP）
    Connected,
    /// 没有可用的无线接口（服务未起完 / 没有网卡）
    NoInterface,
    /// 多个无线接口且状态不一致，无法确定该看哪一个
    Multiple,
    /// 查询失败或超时，或前一次查询尚未结束
    QueryFailed,
    /// 过渡状态、未就绪或无法识别的状态
    Unsupported,
}

impl WlanLink {
    pub fn reason(self) -> &'static str {
        match self {
            WlanLink::Disconnected => "无线接口已全部断开",
            WlanLink::Connected => "已关联",
            WlanLink::NoInterface => "无可用无线接口",
            WlanLink::Multiple => "存在多个无线接口",
            WlanLink::QueryFailed => "查询失败或超时",
            WlanLink::Unsupported => "过渡状态或状态无法识别",
        }
    }

    pub fn is_disconnected(self) -> bool {
        self == WlanLink::Disconnected
    }
}

/// 关联状态的三种取值，供巡查流程直接使用。
///
/// 和 `WlanLink` 的区别：这里关心的是"连着谁"，`WlanLink` 只关心"能不能快进"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NativeState {
    /// 已关联到某个网络，附带系统里的配置名（可能为空）
    Connected { ssid: String, profile: String },
    /// 单个接口明确断开
    Disconnected,
    /// 系统明确处于过渡态（正在连接/认证）。netsh 不会给出更有用的结论，
    /// 回退过去只是白花几秒，所以单独标出来。
    Transitional,
    /// 多接口、服务未就绪或查询失败：不能据此判断
    Unknown,
}

/// 扫描到的一个网络。
///
/// `profile` 是 Windows 在"已有保存的配置"时给出的配置名，可以直接拿去连接；
/// 为空表示这个网络没有配置文件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AvailableNetwork {
    pub(super) ssid: String,
    pub(super) profile: String,
}

/// 一次查询的互斥标记：同一类系统调用同时只跑一个。
struct QueryGuard(&'static AtomicBool);

impl Drop for QueryGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// 原生查询没拿到结果的原因。
///
/// 以前一律返回 `None`，调用方只能"猜"是该等一会儿还是该换 `netsh`；开机首次
/// 扫描因此 400ms 就退到要 5 秒的外部命令。把原因分开，回退策略才有依据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum QueryMiss {
    /// 同类别查询上一次还没结束，本次没有发起
    Busy,
    /// 本次等待预算耗尽，查询仍在后台执行（结果留给下一次等待）
    Timeout,
    /// 系统调用明确失败：服务未启动、没有接口、接口不唯一等
    Unavailable,
    /// 无法创建查询线程
    SpawnFailed,
}

impl QueryMiss {
    pub(super) fn describe(self) -> &'static str {
        match self {
            QueryMiss::Busy => "上一次原生查询仍未结束",
            QueryMiss::Timeout => "原生查询超出本次预算，仍在后台执行",
            QueryMiss::Unavailable => "原生接口不可用",
            QueryMiss::SpawnFailed => "无法创建原生查询线程",
        }
    }

    /// 只有"明确不可用"才值得立刻换成 `netsh`。
    ///
    /// `Busy`/`Timeout` 说明系统还在处理同一个 WLAN 请求，此时再起 `netsh`
    /// 只会排在同一个队列后面（实测 5 秒级），应该等它完成再说。
    pub(super) fn native_broken(self) -> bool {
        matches!(self, QueryMiss::Unavailable | QueryMiss::SpawnFailed)
    }
}

/// 带失败原因的有界原生查询；`query` 返回 `None` 记为“接口不可用”。
///
/// WLAN / IPHelper 的调用本身不可取消，所以放到独立线程；guard 留在工作线程，
/// 直到 API 返回、内存释放完才放开，超时后不会不断堆积新的查询线程。
pub(super) fn bounded_query_reason<T: Send + 'static>(
    busy: &'static AtomicBool,
    timeout: Duration,
    query: impl FnOnce() -> Option<T> + Send + 'static,
) -> Result<T, QueryMiss> {
    let deadline = Instant::now() + timeout;
    if timeout.is_zero() {
        return Err(QueryMiss::Timeout);
    }
    if busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Err(QueryMiss::Busy);
    }
    let guard = QueryGuard(busy);
    let (tx, rx) = mpsc::channel();
    if std::thread::Builder::new()
        .name("wifi-native".into())
        .spawn(move || {
            let _guard = guard;
            if Instant::now() < deadline {
                let result = query();
                if Instant::now() < deadline {
                    let _ = tx.send(result);
                }
            }
        })
        .is_err()
    {
        // spawn 失败会丢弃闭包并释放 guard，不会把 busy 永久占住
        return Err(QueryMiss::SpawnFailed);
    }
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Some(value)) if Instant::now() < deadline => Ok(value),
        Ok(Some(_)) => Err(QueryMiss::Timeout),
        Ok(None) => Err(QueryMiss::Unavailable),
        Err(_) => Err(QueryMiss::Timeout),
    }
}

/// 在预算内执行一次原生查询，超时返回 `fallback`。
pub(super) fn bounded_query<T: Send + 'static>(
    busy: &'static AtomicBool,
    timeout: Duration,
    fallback: T,
    query: impl FnOnce() -> T + Send + 'static,
) -> T {
    bounded_query_reason(busy, timeout, move || Some(query())).unwrap_or(fallback)
}

/// `WlanOpenHandle` 的句柄，离开作用域自动关闭。
struct WlanHandle(HANDLE);

impl Drop for WlanHandle {
    fn drop(&mut self) {
        // SAFETY: self.0 是 WlanOpenHandle 返回的有效句柄，Drop 中只关闭一次。
        unsafe { WlanCloseHandle(self.0, std::ptr::null()) };
    }
}

/// `Wlan*` 系列分配的内存，统一用 `WlanFreeMemory` 释放。
///
/// 用类型擦除的指针：接口列表、可用网络列表、配置文件列表、连接属性都走这一个守卫。
struct WlanMemory(*mut c_void);

impl Drop for WlanMemory {
    fn drop(&mut self) {
        // SAFETY: self.0 是 Wlan* API 分配且尚未释放的缓冲区，Drop 中只释放一次。
        unsafe { WlanFreeMemory(self.0) };
    }
}

/// 单个无线接口的标识。
#[derive(Clone, Copy)]
struct Interface {
    guid: windows_sys::core::GUID,
    state: WLAN_INTERFACE_STATE,
}

fn open_handle() -> Option<WlanHandle> {
    // SAFETY: 所有 out 参数都指向本栈帧局部变量；成功后 handle 交给 WlanHandle 释放。
    unsafe {
        let mut handle: HANDLE = std::ptr::null_mut();
        let mut version = 0u32;
        if WlanOpenHandle(2, std::ptr::null(), &mut version, &mut handle) != 0 {
            return None;
        }
        if handle.is_null() {
            return None;
        }
        Some(WlanHandle(handle))
    }
}

/// 枚举出的全部无线接口，保持系统给出的顺序。
fn interfaces(handle: &WlanHandle) -> Option<Vec<Interface>> {
    // SAFETY: list 由 WlanEnumInterfaces 分配并立即交给 WlanMemory 释放；条目数已截断到 MAX_WIFI_ENTRIES。
    unsafe {
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        if WlanEnumInterfaces(handle.0, std::ptr::null(), &mut list) != 0 || list.is_null() {
            return None;
        }
        let _memory = WlanMemory(list.cast());
        let count = ((*list).dwNumberOfItems as usize).min(MAX_WIFI_ENTRIES);
        let first = std::ptr::addr_of!((*list).InterfaceInfo)
            as *const windows_sys::Win32::NetworkManagement::WiFi::WLAN_INTERFACE_INFO;
        let mut found = Vec::with_capacity(count);
        for index in 0..count {
            let info = &*first.add(index);
            found.push(Interface {
                guid: info.InterfaceGuid,
                state: info.isState,
            });
        }
        Some(found)
    }
}

/// 多接口时该用哪一个：只有一个就用它；多个时优先已连接的那个，都断开取第一个。
///
/// 旧的 `single_interface` 要求“恰好一个”，多一个就整条原生路径放弃。2026-12-03
/// 那台台式机给出了反例：USB 网卡 AIC8800D80 把同一个设备枚举成 `WLAN` 和
/// `WLAN 4`，于是读状态、扫描、连接三条路径全部返回 `None`——现场表现是点登录
/// 0.5 秒就报“无法使用 iHBUT”，而且永远不会主动重连。
///
/// 单接口时返回值与旧实现完全一致（0 号），笔记本用户不受影响。
fn pick_index(count: usize, connected: &[bool]) -> Option<usize> {
    match count {
        0 => None,
        1 => Some(0),
        _ => connected.iter().position(|c| *c).or(Some(0)),
    }
}

fn pick_interface(handle: &WlanHandle) -> Option<Interface> {
    let list = interfaces(handle)?;
    let connected: Vec<bool> = list
        .iter()
        .map(|item| item.state == wlan_interface_state_connected)
        .collect();
    let index = pick_index(list.len(), &connected)?;
    list.get(index).copied()
}

/// 把枚举到的接口状态归成一个结论。
///
/// 多接口机器的判据与 [`pick_index`] 保持一致：只要有一个接口连着，就当作
/// “已关联”（不去动用户的网络）；全部断开才算 `Disconnected`（可以放心重连）。
///
/// 旧实现遇到多接口一律返回 `Multiple`，代价有两处：登录时的 6 秒就绪等待
/// 不会提前收工（多等 5.7 秒），界面「登录」也不会自动补连 Wi-Fi。那台
/// AIC8800D80 的台式机正好两个接口都断开，等于两条捷径都关掉了。
pub(super) fn classify_wlan_state(states: &[WLAN_INTERFACE_STATE]) -> WlanLink {
    let connected = states
        .iter()
        .filter(|s| **s == wlan_interface_state_connected)
        .count();
    let disconnected = states
        .iter()
        .filter(|s| **s == wlan_interface_state_disconnected)
        .count();
    match states.len() {
        0 => WlanLink::NoInterface,
        1 if connected == 1 => WlanLink::Connected,
        1 if disconnected == 1 => WlanLink::Disconnected,
        1 => WlanLink::Unsupported,
        _ if connected > 0 => WlanLink::Connected,
        n if disconnected == n => WlanLink::Disconnected,
        _ => WlanLink::Multiple,
    }
}

/// 仅用于提前结束连接前的等待；无法明确识别时保持原来的等待策略。
pub fn wlan_link(timeout: Duration) -> WlanLink {
    static BUSY: AtomicBool = AtomicBool::new(false);
    bounded_query(&BUSY, timeout, WlanLink::QueryFailed, read_link)
}

fn read_link() -> WlanLink {
    let Some(handle) = open_handle() else {
        return WlanLink::QueryFailed;
    };
    // SAFETY: list 由 WlanEnumInterfaces 分配并立即交给 WlanMemory 释放；条目数已截断到 MAX_WIFI_ENTRIES。
    unsafe {
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        if WlanEnumInterfaces(handle.0, std::ptr::null(), &mut list) != 0 || list.is_null() {
            return WlanLink::QueryFailed;
        }
        let _memory = WlanMemory(list.cast());
        // 零接口时不能为变长数组创建包含首元素的引用：只取地址、不解引用。
        let count = ((*list).dwNumberOfItems as usize).min(MAX_WIFI_ENTRIES);
        let first = std::ptr::addr_of!((*list).InterfaceInfo)
            as *const windows_sys::Win32::NetworkManagement::WiFi::WLAN_INTERFACE_INFO;
        let states: Vec<WLAN_INTERFACE_STATE> =
            (0..count).map(|i| (*first.add(i)).isState).collect();
        classify_wlan_state(&states)
    }
}

/// 读当前关联状态，拿不到 SSID 就返回 `Unknown`（交给 netsh 复核）。
pub(super) fn identify(deadline: Instant) -> NativeState {
    let budget = STATE_BUDGET.min(deadline.saturating_duration_since(Instant::now()));
    bounded_query(&STATE_BUSY, budget, NativeState::Unknown, read_state)
}

fn read_state() -> NativeState {
    let Some(handle) = open_handle() else {
        return NativeState::Unknown;
    };
    let Some(interface) = pick_interface(&handle) else {
        return NativeState::Unknown;
    };
    // 用守卫而不是把常量直接当模式：windows-sys 的常量名是小写，
    // 直接匹配会触发 non_upper_case_globals。
    match interface.state {
        state if state == wlan_interface_state_disconnected => NativeState::Disconnected,
        // 已关联但拿不到 SSID 时不能猜：只有真正读到名字才算 Connected。
        // 读不到名字说明还在过渡，netsh 那边同样是过渡态。
        state if state == wlan_interface_state_connected => {
            read_connection(&handle, &interface.guid).unwrap_or(NativeState::Transitional)
        }
        _ => NativeState::Transitional,
    }
}

fn read_connection(handle: &WlanHandle, guid: &windows_sys::core::GUID) -> Option<NativeState> {
    // SAFETY: out 参数都是本栈帧局部变量；data 由 WlanQueryInterface 分配并交给 WlanMemory 释放，非空检查后才解引用。
    unsafe {
        let mut size = 0u32;
        let mut data: *mut c_void = std::ptr::null_mut();
        let mut opcode_type: i32 = 0;
        if WlanQueryInterface(
            handle.0,
            guid,
            wlan_intf_opcode_current_connection,
            std::ptr::null(),
            &mut size,
            &mut data,
            &mut opcode_type,
        ) != 0
            || data.is_null()
        {
            return None;
        }
        let _memory = WlanMemory(data);
        let attributes = &*(data as *const WLAN_CONNECTION_ATTRIBUTES);
        let ssid = ssid_string(&attributes.wlanAssociationAttributes.dot11Ssid);
        if ssid.is_empty() {
            return None;
        }
        Some(NativeState::Connected {
            ssid,
            profile: wide_string(&attributes.strProfileName),
        })
    }
}

/// 一次列表读取的阶段耗时。
///
/// 以前只知道"原生查询慢"，慢在打开句柄、请求扫描还是读列表只能靠猜。把这几段
/// 分开计时，日志才能指出该修哪一段；各段顺序执行，可以直接相加。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct ScanTrace {
    /// 打开 WLAN 句柄
    pub handle_ms: u128,
    /// 枚举无线接口
    pub iface_ms: u128,
    /// 请求系统重新扫描（只在刷新时有值）
    pub trigger_ms: Option<u128>,
    /// 读取并解析可用网络列表
    pub read_ms: u128,
    /// 工作线程从开始到返回的总耗时
    pub total_ms: u128,
    /// 这次读取是否请求了系统扫描
    pub refresh: bool,
    /// 结果是否在至少一次等待超时之后才取得
    pub late: bool,
}

impl ScanTrace {
    /// 阶段拆解，用于日志。
    pub(super) fn stages(&self) -> String {
        let mut parts = vec![
            format!("句柄 {}ms", self.handle_ms),
            format!("接口 {}ms", self.iface_ms),
        ];
        if let Some(ms) = self.trigger_ms {
            parts.push(format!("请求扫描 {}ms", ms));
        }
        parts.push(format!("读列表 {}ms", self.read_ms));
        parts.join(" / ")
    }

    /// 日志里的数据来源：先读缓存还是请求了刷新。
    pub(super) fn source(&self) -> &'static str {
        if self.refresh {
            "原生·刷新"
        } else {
            "原生·缓存"
        }
    }
}

/// 一次查询的产物：读到的列表（`None` 表示读失败）和阶段耗时。
#[derive(Debug)]
struct ScanResult {
    nets: Option<Vec<AvailableNetwork>>,
    trace: ScanTrace,
}

/// 正在执行或已有结果、等待被取走的列表查询。
///
/// 关键点：等待方超时**不会**丢掉接收端。查询继续在后台跑，下一次调用接着从
/// 同一个通道取结果——开机首次读取动辄超过一秒，丢掉重来只会永远拿不到。
struct ScanJob {
    /// 属于哪一次巡查；换了巡查就不再复用，避免把上一次的旧列表当成新结果
    seq: u32,
    started: Instant,
    /// 等待方超时放回的次数，大于 0 说明这次结果是"迟到的"
    timeouts: u32,
    rx: mpsc::Receiver<ScanResult>,
}

static SCAN_JOB: Mutex<Option<ScanJob>> = Mutex::new(None);

fn scan_slot() -> MutexGuard<'static, Option<ScanJob>> {
    SCAN_JOB
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 起一个新的列表查询线程；`refresh` 为真时先请求系统扫描。
fn start_scan_job(refresh: bool, seq: u32) -> Result<ScanJob, QueryMiss> {
    if SCAN_BUSY
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Err(QueryMiss::Busy);
    }
    let guard = QueryGuard(&SCAN_BUSY);
    let (tx, rx) = mpsc::channel();
    let started = Instant::now();
    let spawned = std::thread::Builder::new()
        .name("wifi-scan".into())
        .spawn(move || {
            // guard 跟着工作线程走：API 返回、内存释放完才允许下一次查询
            let _guard = guard;
            // 多晚都送回结果，是否采用由等待方按有效期判断
            let _ = tx.send(read_networks(refresh));
        })
        .is_ok();
    if !spawned {
        return Err(QueryMiss::SpawnFailed);
    }
    Ok(ScanJob {
        seq,
        started,
        timeouts: 0,
        rx,
    })
}

/// 把没等到结果的查询放回槽位，供下一轮接着等。
fn keep_job(mut job: ScanJob) {
    job.timeouts += 1;
    let mut slot = scan_slot();
    if slot.is_none() {
        *slot = Some(job);
    }
}

/// 取一次列表结果：优先接着等已有查询，没有才新起一个。
///
/// `wait_until` 只限制**这次等多久**；超时不会取消后台查询。
fn wait_scan(seq: u32, refresh: bool, wait_until: Instant) -> Result<ScanResult, QueryMiss> {
    let job = {
        let mut slot = scan_slot();
        if slot.as_ref().is_some_and(|job| job.seq != seq) {
            // 上一次巡查遗留的查询：不再等它，线程退出时会自己放开 busy
            *slot = None;
        }
        match slot.take() {
            Some(job) => job,
            None => start_scan_job(refresh, seq)?,
        }
    };
    // 结果可能在上一次等待超时后就已经送到，先无阻塞取一次
    match job.rx.try_recv() {
        Ok(result) => return accept(job, result),
        Err(mpsc::TryRecvError::Disconnected) => return Err(QueryMiss::Unavailable),
        Err(mpsc::TryRecvError::Empty) => {}
    }
    let remaining = wait_until.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        keep_job(job);
        return Err(QueryMiss::Timeout);
    }
    match job.rx.recv_timeout(remaining) {
        Ok(result) => accept(job, result),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            keep_job(job);
            Err(QueryMiss::Timeout)
        }
        // 工作线程异常结束：当次失败，下一轮可以重新起
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(QueryMiss::Unavailable),
    }
}

/// 校验结果是否还值得采用，并标记"迟到"。
fn accept(job: ScanJob, mut result: ScanResult) -> Result<ScanResult, QueryMiss> {
    if job.started.elapsed() > SCAN_RESULT_TTL {
        // 太旧的快照不能当作"现在看得见"
        return Err(QueryMiss::Timeout);
    }
    result.trace.late = job.timeouts > 0;
    Ok(result)
}

/// 一次原生扫描的结果：读到列表，或说明为什么没读到。
pub(super) enum ScanOutcome {
    List {
        nets: Vec<AvailableNetwork>,
        trace: ScanTrace,
    },
    Miss {
        miss: QueryMiss,
        trace: Option<ScanTrace>,
    },
}

/// 读一次可用网络列表，必要时触发系统扫描。
///
/// 先读缓存：开机时 `WlanScan` 自己可能就是那个慢调用，而缓存里往往已经有目标。
/// 缓存里没有目标才请求刷新，并在剩余预算内轮询列表。
pub(super) fn discover(target: &str, seq: u32, deadline: Instant, wait: Duration) -> ScanOutcome {
    let cache_until = deadline.min(Instant::now() + wait);
    let first = match wait_scan(seq, false, cache_until) {
        Ok(result) => result,
        Err(miss) => return ScanOutcome::Miss { miss, trace: None },
    };
    let Some(mut nets) = first.nets.clone() else {
        // 读列表失败：这是"没查成"，不是"没有这个网络"
        return ScanOutcome::Miss {
            miss: QueryMiss::Unavailable,
            trace: Some(first.trace),
        };
    };
    let mut trace = first.trace;
    if has_target(&nets, target) || Instant::now() >= deadline {
        return ScanOutcome::List { nets, trace };
    }

    // 缓存里没有目标：请求一次系统扫描，再在剩余预算内轮询列表。
    // `WlanScan` 只是把请求排进队列，返回值不代表扫描完成，必须重新读列表。
    let poll_until = deadline.min(Instant::now() + SCAN_REFRESH_WAIT);
    let mut refreshed = false;
    while Instant::now() < poll_until {
        let refresh = !refreshed;
        let step = if refresh {
            SCAN_TRIGGER_BUDGET
        } else {
            QUERY_BUDGET
        };
        let step_until = poll_until.min(Instant::now() + step);
        match wait_scan(seq, refresh, step_until) {
            Ok(result) => {
                refreshed = true;
                match result.nets {
                    Some(fresh) => {
                        let found = has_target(&fresh, target);
                        nets = fresh;
                        trace = result.trace;
                        if found {
                            break;
                        }
                    }
                    // 读失败就保留缓存结果：别因为一次抖动退回 netsh 的 5 秒路径
                    None => break,
                }
            }
            Err(_) => break,
        }
        if Instant::now() < poll_until {
            std::thread::sleep(SCAN_POLL.min(poll_until.saturating_duration_since(Instant::now())));
        }
    }
    ScanOutcome::List { nets, trace }
}

/// 读可用网络列表，并记录各阶段耗时。
fn read_networks(refresh: bool) -> ScanResult {
    let started = Instant::now();
    let mut trace = ScanTrace {
        refresh,
        ..ScanTrace::default()
    };

    let step = Instant::now();
    let handle = open_handle();
    trace.handle_ms = step.elapsed().as_millis();

    let step = Instant::now();
    let interface = handle.as_ref().and_then(pick_interface);
    trace.iface_ms = step.elapsed().as_millis();

    let nets = match (handle.as_ref(), interface.as_ref()) {
        (Some(handle), Some(interface)) => {
            if refresh {
                // SAFETY: 句柄与接口引用由外层持有且有效；WlanScan 的三个可选缓冲区指针传空表示不需要。
                trace.trigger_ms = Some(unsafe {
                    let step = Instant::now();
                    // 失败也不影响后续读列表：列表里可能已经有缓存结果
                    WlanScan(
                        handle.0,
                        &interface.guid,
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                    );
                    step.elapsed().as_millis()
                });
            }
            let step = Instant::now();
            // SAFETY: handle 与 interface 是刚取得的有效引用；list_networks 内部自行管理分配与释放。
            let nets = unsafe { list_networks(handle, &interface.guid) };
            trace.read_ms = step.elapsed().as_millis();
            nets
        }
        _ => None,
    };

    trace.total_ms = started.elapsed().as_millis();
    // 诊断用，不参与任何判断：原生列表查询到底要多久。
    //
    // 冷启动时 `wait_scan` 会在 2.5 秒额度用完时放弃**等待**，而这次查询仍在
    // 后台跑——它最终几毫秒返回，决定了「2.5 秒预算该不该放宽」。
    // 只在「丰富」视图可见：简洁视图的 WIFI 规则只放失败/超时/地址可用。
    logx::write(
        "WIFI",
        &format!(
            "原生列表 {}ms：{} 个网络（{}）",
            trace.total_ms,
            nets.as_ref().map_or(0, Vec::len),
            if refresh { "含扫描请求" } else { "仅读缓存" }
        ),
    );
    ScanResult { nets, trace }
}

unsafe fn list_networks(
    handle: &WlanHandle,
    guid: &windows_sys::core::GUID,
) -> Option<Vec<AvailableNetwork>> {
    let mut list: *mut WLAN_AVAILABLE_NETWORK_LIST = std::ptr::null_mut();
    if WlanGetAvailableNetworkList(handle.0, guid, 0, std::ptr::null(), &mut list) != 0
        || list.is_null()
    {
        return None;
    }
    let _memory = WlanMemory(list.cast());
    let count = ((*list).dwNumberOfItems as usize).min(MAX_WIFI_ENTRIES);
    // 变长数组：只能按元素指针偏移，不能对 `Network` 建引用
    let first = std::ptr::addr_of!((*list).Network) as *const WLAN_AVAILABLE_NETWORK;
    let mut found = Vec::with_capacity(count);
    for index in 0..count {
        let item = &*first.add(index);
        let ssid = ssid_string(&item.dot11Ssid);
        if ssid.is_empty() {
            continue;
        }
        found.push(AvailableNetwork {
            ssid,
            profile: wide_string(&item.strProfileName),
        });
    }
    Some(found)
}

/// 系统里保存的配置名。与 `netsh wlan show profiles` 等价，但不用起进程。
pub(super) fn profile_names(deadline: Instant) -> Option<Vec<String>> {
    let budget = QUERY_BUDGET.min(deadline.saturating_duration_since(Instant::now()));
    bounded_query(&PROFILE_BUSY, budget, None, read_profiles)
}

fn read_profiles() -> Option<Vec<String>> {
    let handle = open_handle()?;
    let interface = pick_interface(&handle)?;
    // SAFETY: list 由 WlanGetProfileList 分配并交给 WlanMemory 释放；条目数已截断到 MAX_WIFI_ENTRIES。
    unsafe {
        let mut list: *mut WLAN_PROFILE_INFO_LIST = std::ptr::null_mut();
        if WlanGetProfileList(
            handle.0,
            &interface.guid,
            std::ptr::null(),
            &mut list,
        ) != 0
            || list.is_null()
        {
            return None;
        }
        let _memory = WlanMemory(list.cast());
        let count = ((*list).dwNumberOfItems as usize).min(MAX_WIFI_ENTRIES);
        let first = std::ptr::addr_of!((*list).ProfileInfo) as *const WLAN_PROFILE_INFO;
        let mut names = Vec::with_capacity(count);
        for index in 0..count {
            let info = &*first.add(index);
            names.push(wide_string(&info.strProfileName));
        }
        Some(names)
    }
}

/// 用配置名连接，接口由 GUID 明确指定。
///
/// 不用 `netsh wlan connect`：那个命令靠 `interface=` 传接口名，网卡描述带空格
/// （英文系统的 "Wireless Network Adapter"）就得处理引号转义，很容易连不上。
/// 返回 `false` 时调用方仍有一次 netsh 兜底。
pub(super) fn connect_profile(profile: &str, deadline: Instant) -> bool {
    let budget = QUERY_BUDGET.min(deadline.saturating_duration_since(Instant::now()));
    let name: Vec<u16> = profile.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: name 在闭包内以 NUL 结尾且存活到调用结束；WLAN_CONNECTION_PARAMETERS 各指针指向本栈帧数据或为空。
    bounded_query(&CONNECT_BUSY, budget, false, move || unsafe {
        let Some(handle) = open_handle() else {
            return false;
        };
        let Some(interface) = pick_interface(&handle) else {
            return false;
        };
        let parameters = WLAN_CONNECTION_PARAMETERS {
            wlanConnectionMode: wlan_connection_mode_profile,
            strProfile: name.as_ptr(),
            pDot11Ssid: std::ptr::null_mut(),
            pDesiredBssidList: std::ptr::null_mut(),
            dot11BssType: dot11_BSS_type_any,
            dwFlags: 0,
        };
        WlanConnect(
            handle.0,
            &interface.guid,
            &parameters,
            std::ptr::null(),
        ) == 0
    })
}

/// 无线网卡自己是否已经拿到可用 IPv4。
///
/// `local_ip_for(门户)` 看的是"路由选中的源地址"，多网卡 / VPN 时可能来自别的
/// 接口，不能代表无线网卡自己拿到了 DHCP。这里直接问网卡。
///
/// 返回 `None` 表示判断不了（没有正在工作的无线网卡、多网卡、API 失败），
/// 调用方必须退回原来的路由判断——不能把"查不到"当成"没拿到"。
pub(super) fn wlan_ipv4_ready(deadline: Instant) -> Option<bool> {
    let budget = IP_BUDGET.min(deadline.saturating_duration_since(Instant::now()));
    bounded_query(&IP_BUSY, budget, None, read_wlan_ipv4_ready)
}

fn read_wlan_ipv4_ready() -> Option<bool> {
    const FLAGS: u32 = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    // SAFETY: 先探测所需大小，再用按 u64 对齐的缓冲调用；指针与长度一致。
    unsafe {
        let mut size = 0u32;
        let probe = GetAdaptersAddresses(
            AF_INET as u32,
            FLAGS,
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut size,
        );
        if probe != ERROR_BUFFER_OVERFLOW || size == 0 {
            return None;
        }
        // 用 u64 缓冲保证 8 字节对齐：`IP_ADAPTER_ADDRESSES_LH` 里有 u64 / 指针字段，
        // 直接给 Vec<u8> 不保证对齐。
        let words = (size as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buffer = vec![0u64; words];
        let mut size = (words * std::mem::size_of::<u64>()) as u32;
        let status = GetAdaptersAddresses(
            AF_INET as u32,
            FLAGS,
            std::ptr::null(),
            buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        );
        if status != 0 {
            return None;
        }
        let mut count = 0usize;
        let mut ready = false;
        let mut cursor = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cursor.is_null() {
            let adapter = &*cursor;
            if adapter.IfType == IF_TYPE_IEEE80211 && adapter.OperStatus == IfOperStatusUp {
                count += 1;
                ready = adapter_has_usable_ipv4(adapter);
            }
            cursor = adapter.Next;
        }
        // 0 个（无线关了 / 服务没起）或多个（不知道看哪个）都不下结论
        if count == 1 {
            Some(ready)
        } else {
            None
        }
    }
}

/// 单个适配器上是否有可用的 IPv4 地址。
unsafe fn adapter_has_usable_ipv4(adapter: &IP_ADAPTER_ADDRESSES_LH) -> bool {
    let mut address = adapter.FirstUnicastAddress;
    while !address.is_null() {
        let sockaddr = (*address).Address.lpSockaddr;
        if !sockaddr.is_null() && (*sockaddr).sa_family == AF_INET {
            // `SOCKADDR.sa_data` 从 sin_port 开始，IPv4 地址在 sa_data[2..6]
            let data = (*sockaddr).sa_data;
            let ip = std::net::Ipv4Addr::new(
                data[2] as u8,
                data[3] as u8,
                data[4] as u8,
                data[5] as u8,
            );
            if super::is_usable_ip(&ip.to_string()) {
                return true;
            }
        }
        address = (*address).Next;
    }
    false
}

fn has_target(list: &[AvailableNetwork], target: &str) -> bool {
    list.iter().any(|n| n.ssid.eq_ignore_ascii_case(target))
}

/// `DOT11_SSID` 是原始字节，按 UTF-8 宽松解码（与 netsh 输出同一套处理）。
fn ssid_string(ssid: &DOT11_SSID) -> String {
    let len = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
    String::from_utf8_lossy(&ssid.ucSSID[..len]).to_string()
}

/// 定长 UTF-16 缓冲转字符串，遇到 NUL 截断。
fn wide_string(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

static STATE_BUSY: AtomicBool = AtomicBool::new(false);
static SCAN_BUSY: AtomicBool = AtomicBool::new(false);
static PROFILE_BUSY: AtomicBool = AtomicBool::new(false);
static CONNECT_BUSY: AtomicBool = AtomicBool::new(false);
static IP_BUSY: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
mod tests {
    use super::*;

    /// 这些用例共用全局扫描槽位和 busy 标记，必须串行执行。
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock() -> MutexGuard<'static, ()> {
        TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn result(nets: &[&str]) -> ScanResult {
        ScanResult {
            nets: Some(
                nets.iter()
                    .map(|ssid| AvailableNetwork {
                        ssid: (*ssid).to_string(),
                        profile: (*ssid).to_string(),
                    })
                    .collect(),
            ),
            trace: ScanTrace::default(),
        }
    }

    /// 往槽位里放一个假任务，返回发送端用于模拟"后台查询完成"。
    fn install(seq: u32, started: Instant) -> mpsc::Sender<ScanResult> {
        let (tx, rx) = mpsc::channel();
        *scan_slot() = Some(ScanJob {
            seq,
            started,
            timeouts: 0,
            rx,
        });
        tx
    }

    #[test]
    fn late_result_stays_available_after_a_timeout() {
        let _guard = lock();
        *scan_slot() = None;
        let tx = install(9, Instant::now());

        let first = wait_scan(9, false, Instant::now() + Duration::from_millis(30));
        assert!(matches!(first, Err(QueryMiss::Timeout)));
        // 超时只放弃等待：任务要留在槽位里，并记下已经等过一轮
        assert!(scan_slot()
            .as_ref()
            .is_some_and(|job| job.seq == 9 && job.timeouts == 1));

        tx.send(result(&["iHBUT"])).unwrap();
        let second = wait_scan(9, false, Instant::now() + Duration::from_millis(500));
        let second = second.expect("上次超时后的结果必须还能取到");
        assert_eq!(second.nets.unwrap()[0].ssid, "iHBUT");
        assert!(second.trace.late, "迟到结果要能被日志标出来");
        assert!(scan_slot().is_none(), "取走结果后不该继续占着槽位");
    }

    #[test]
    fn job_from_previous_pass_is_not_reused() {
        let _guard = lock();
        *scan_slot() = None;
        let tx = install(1, Instant::now());
        // 占住 busy，模拟上一次巡查的查询还卡在系统调用里：本次不该再起一个
        SCAN_BUSY.store(true, Ordering::Release);
        let outcome = wait_scan(2, false, Instant::now() + Duration::from_millis(50));
        assert!(matches!(outcome, Err(QueryMiss::Busy)));
        SCAN_BUSY.store(false, Ordering::Release);
        assert!(scan_slot().is_none(), "换巡查后旧任务必须丢弃");
        drop(tx);
    }

    #[test]
    fn expired_snapshot_is_not_reported_as_current() {
        let _guard = lock();
        *scan_slot() = None;
        let started = Instant::now() - SCAN_RESULT_TTL - Duration::from_secs(1);
        let tx = install(3, started);
        tx.send(result(&["iHBUT"])).unwrap();
        let outcome = wait_scan(3, false, Instant::now() + Duration::from_millis(100));
        assert!(matches!(outcome, Err(QueryMiss::Timeout)));
        assert!(scan_slot().is_none(), "过期快照用掉就丢");
    }

    #[test]
    fn repeated_timeouts_keep_one_job_and_count_waits() {
        // 累计等待到上限之前，重复等待同一个查询只应该增加计数，
        // 绝不能重新发起查询：开机时首次读取本来就慢，重来一次只会更慢。
        let _guard = lock();
        *scan_slot() = None;
        let tx = install(11, Instant::now());
        for expected in 1..=3 {
            // 截止时间已过：不阻塞，直接走"放回槽位"的分支
            let outcome = wait_scan(11, false, Instant::now());
            assert!(matches!(outcome, Err(QueryMiss::Timeout)));
            assert!(scan_slot()
                .as_ref()
                .is_some_and(|job| job.seq == 11 && job.timeouts == expected));
        }
        tx.send(result(&["iHBUT"])).unwrap();
        let late = wait_scan(11, false, Instant::now() + Duration::from_millis(200))
            .expect("多次等待后结果仍要能取回");
        assert!(late.trace.late, "等过三轮的结果必须标成迟到");
        assert_eq!(late.nets.unwrap()[0].ssid, "iHBUT");
        assert!(scan_slot().is_none(), "取走后不能继续占着槽位");
    }

    #[test]
    fn failed_list_read_is_not_an_empty_list() {
        // `nets: None` 是"没读成"，`Some(vec![])` 是"读到了、附近没有"。
        // 刷新失败时必须保留缓存列表，不能把失败当成"目标消失"。
        let failed = ScanResult {
            nets: None,
            trace: ScanTrace::default(),
        };
        assert!(failed.nets.is_none(), "读失败不能被解释成空列表");
        let empty = ScanResult {
            nets: Some(Vec::new()),
            trace: ScanTrace::default(),
        };
        assert!(empty.nets.as_ref().is_some_and(Vec::is_empty));
    }

    #[test]
    fn worker_that_dies_without_answering_is_a_failure() {
        // 线程异常结束（发送端被丢弃）要报"没查成"，让调用方还能重试或回退，
        // 不能当成"读到空列表"——那会被解释成"附近没有校园网"。
        let _guard = lock();
        *scan_slot() = None;
        let tx = install(4, Instant::now());
        drop(tx);
        let outcome = wait_scan(4, false, Instant::now() + Duration::from_millis(100));
        assert!(matches!(outcome, Err(QueryMiss::Unavailable)));
        assert!(scan_slot().is_none());
    }

    #[test]
    fn pick_index_keeps_single_interface_behaviour() {
        // 只有一个接口时必须和旧实现完全一致，笔记本用户不受影响。
        assert_eq!(pick_index(1, &[false]), Some(0));
        assert_eq!(pick_index(1, &[true]), Some(0));
        assert_eq!(pick_index(0, &[]), None);
    }

    #[test]
    fn pick_index_prefers_the_connected_one() {
        // AIC8800D80 的现场：两个接口，只有第二个连着 iHBUT。
        // 旧实现遇到这种数量直接放弃，导致读状态/扫描/连接三条路径全废。
        assert_eq!(pick_index(2, &[false, true]), Some(1));
        assert_eq!(pick_index(3, &[false, false, true]), Some(2));
        // 都断开时仍要给出一个候选，否则掉线后永远不会尝试重连。
        assert_eq!(pick_index(2, &[false, false]), Some(0));
    }
}
