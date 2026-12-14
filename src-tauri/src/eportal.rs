//! 湖工大 eportal 协议实现
//!
//! 由早期独立的 Python 验证脚本逐段翻译而来，两者行为应保持一致。
//!
//! # 四条实测铁律
//! 1. **加密的不是密码**：明文是 `reverse(密码 + ">" + mac提示)`，
//!    mac提示取 URL 的 `mac` 参数、缺失为 `111111111`。见 [`password_plaintext`]。
//! 2. **login 是幂等的**：在线状态下重复调用全部成功，不会互相踢。
//! 3. **登录后必须轮询复核**：1 秒内查是 `wait`，约 2 秒后才 `success`。
//! 4. **注销不会锁账号**：2026-11-12 实测注销后 6 秒、19 秒重登均成功。
//!    早前"锁 5 分钟"的结论是 RSA 明文错误导致的误判，已作废。

use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

// ---------------------------------------------------------------------------
// 常量
// ---------------------------------------------------------------------------

pub const DEFAULT_PORTAL_HOST: &str = "172.16.54.18";
pub const INTERFACE_PATH: &str = "/eportal/InterFace.do";
#[allow(dead_code)]
pub const INDEX_PATH: &str = "/eportal/index.jsp";

pub const DEFAULT_TIMEOUT_SECS: u64 = 6;

/// 并发探针的收尾上界：单路最坏 3 秒连接 + 3 秒读取，留一点余量。
///
/// 这里只是“等结果”的上界，不是每路请求的超时；拿到有效结论会立刻返回。
const PROBE_COLLECT_BUDGET: Duration = Duration::from_millis(6500);

/// 域名兜底探针。
///
/// 只做最后一道保险 —— 未认证时校园网不解析公网 DNS，域名探针会卡 11 秒后
/// 报 `os error 11001`。所以主路径一律走 IP 直连，见 [`probe`]。
pub const FALLBACK_PROBE: &str = "http://connectivitycheck.gstatic.com/generate_204";

pub const UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

/// 登录后复核的参数。12 次 × 500ms ≈ 6 秒覆盖，服务端通常 1.5~2 秒翻成 success。
pub const VERIFY_ATTEMPTS: u32 = 12;
pub const VERIFY_INTERVAL: Duration = Duration::from_millis(500);

/// 复核阶段的**绝对**时间上限。
///
/// 12 次只是"最多问几次"，不是时间保证：每次请求自己还有 6 秒超时，
/// 网络半通时 12×6s + 11×500ms ≈ 77 秒，用户看到的就是开机后卡住不动。
/// 这里兜住总时长，超了就按当前结果收工。
pub const VERIFY_BUDGET: Duration = Duration::from_secs(15);

/// 认证页最多读这么多字节。只用于确认页面里有没有 `queryString`。
const MAX_PAGE_BYTES: u64 = 256 * 1024;

/// 运营商，值直接对应 `service` 参数
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operator {
    #[serde(rename = "DX")]
    Dx,
    #[serde(rename = "YD")]
    Yd,
    #[serde(rename = "LT")]
    Lt,
    #[serde(rename = "default")]
    Campus,
}

impl Operator {
    pub fn code(self) -> &'static str {
        match self {
            Operator::Dx => "DX",
            Operator::Yd => "YD",
            Operator::Lt => "LT",
            Operator::Campus => "default",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Operator::Dx => "电信",
            Operator::Yd => "移动",
            Operator::Lt => "联通",
            Operator::Campus => "校园网",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "DX" => Some(Operator::Dx),
            "YD" => Some(Operator::Yd),
            "LT" => Some(Operator::Lt),
            "default" => Some(Operator::Campus),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// 数据结构（全部对应实测返回的字段名）
// ---------------------------------------------------------------------------

/// `method=pageInfo` 的响应，只取用得到的字段
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PageInfo {
    pub password_encrypt: Option<String>,
    pub public_key_exponent: Option<String>,
    pub public_key_modulus: Option<String>,
    pub valid_code_url: Option<String>,
    pub announcement: Option<String>,
    pub self_url: Option<String>,
}

impl PageInfo {
    /// 服务端是否要求 RSA 加密密码（实测为字符串 "true"）。
    ///
    /// **只有服务端明确写 `false` 才允许明文**。字段缺失时按"要加密"处理：
    /// 认证页是 HTTP 下发、可被中间人改写，若把"没写"解释成"不用加密"，
    /// 攻击者只要让 pageInfo 返回 `{}` 就能骗客户端把密码明文发出去。
    /// 宁可因为缺少公钥而报错（用户能看到"门户响应异常"），也不能静默降级。
    pub fn needs_encrypt(&self) -> bool {
        match self.password_encrypt.as_deref() {
            Some(v) => !v.eq_ignore_ascii_case("false"),
            None => true,
        }
    }
}

/// `method=getOnlineUserInfo` 的响应
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OnlineInfo {
    pub result: Option<String>,
    pub message: Option<String>,
    pub user_index: Option<String>,
    pub user_id: Option<String>,
    pub user_name: Option<String>,
    pub user_ip: Option<String>,
    pub user_mac: Option<String>,
    pub service: Option<String>,
    pub real_service_name: Option<String>,
    pub user_package: Option<String>,
    pub user_group: Option<String>,
    pub max_leaving_time: Option<String>,
    pub keepalive_interval: Option<i64>,
}

impl OnlineInfo {
    pub fn is_online(&self) -> bool {
        self.result.as_deref() == Some("success")
    }

    /// `wait` 表示会话还没建立完，通常再等 1~2 秒就变 success
    pub fn is_pending(&self) -> bool {
        self.result.as_deref() == Some("wait")
    }
}

/// `method=login` / `method=logout` 的响应
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LoginReport {
    pub result: Option<String>,
    pub message: Option<String>,
    pub user_index: Option<String>,
    pub keepalive_interval: Option<i64>,
}

impl LoginReport {
    pub fn accepted(&self) -> bool {
        self.result.as_deref() == Some("success")
    }

    pub fn message(&self) -> String {
        self.message.clone().unwrap_or_default()
    }
}

/// 一次接入会话的参数，每次连 WiFi 都要重新取
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct PortalSession {
    /// 未编码的原始串，含 wlanuserip / nasip / wlanparameter 等
    pub query_string: String,
    /// 登录成功后服务端下发
    pub user_index: String,
    /// 本机在校园网里的 IP
    pub access_ip: String,
    /// 本机 MAC（来自 wlanparameter）
    pub access_mac: String,
}

impl PortalSession {
    /// 从 302 的 Location 里切出 queryString 并解析关键字段
    pub fn from_location(location: &str) -> Option<Self> {
        let qs = location.split_once('?')?.1;
        if qs.is_empty() {
            return None;
        }
        Some(Self {
            access_ip: extract_param(qs, "wlanuserip").unwrap_or_default(),
            access_mac: extract_param(qs, "wlanparameter").unwrap_or_default(),
            query_string: qs.to_string(),
            user_index: String::new(),
        })
    }
}

fn extract_param(qs: &str, key: &str) -> Option<String> {
    qs.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            Some(v.to_string())
        } else {
            None
        }
    })
}

// ---------------------------------------------------------------------------
// 接入参数缓存
// ---------------------------------------------------------------------------

/// 上一次认证成功时，302 跳转里带来的 NAS 参数。
///
/// 这四个值在同一个校园网内是稳定的：2026-11-19 至 11-20 的 80 次认证里，
/// `wlanacname=logic`、`nasip=10.253.0.17`、`wlanparameter=02-00-00-00-00-01`、
/// `userlocation=ethtrunk/3:3946.0` 一个字都没变过。只有 `wlanuserip` 每次开机
/// 不同，而它正是本机地址，本地就能读到——所以缓存这四个、现取 IP，就能自己
/// 拼出可用的 queryString，不必等四路探针把 302 拿回来。
///
/// 为什么值得缓存：探针首果的实测耗时在 15ms ~ 1667ms 之间跳（冷启动时工作
/// 线程被系统推迟调度），这一段是整条链路上最不可控的等待。命中缓存时归零。
///
/// 失效兜底：提交或复核失败会清掉缓存，下一轮回到探针重新取参数并刷新。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NasCache {
    pub wlanacname: String,
    pub nasip: String,
    pub wlanparameter: String,
    pub userlocation: String,
}

/// 缓存文件路径。与凭据同目录，但**不含任何秘密**，只是一组网络参数。
fn nas_cache_path() -> Option<std::path::PathBuf> {
    Some(crate::config::local_dir().ok()?.join("nas-cache.json"))
}

impl NasCache {
    /// 从 queryString 里提取。缺字段或 MAC 不可用时返回 `None`：AC 在部分劫持
    /// 场景会把 `wlanparameter` 填成全零，缓存它只会让下一次提交必然失败。
    pub fn from_query_string(qs: &str) -> Option<Self> {
        let wlanacname = extract_param(qs, "wlanacname")?;
        let nasip = extract_param(qs, "nasip")?;
        let wlanparameter = extract_param(qs, "wlanparameter")?;
        let userlocation = extract_param(qs, "userlocation")?;
        if wlanacname.is_empty() || nasip.is_empty() || !is_usable_mac(&wlanparameter) {
            return None;
        }
        Some(Self {
            wlanacname,
            nasip,
            wlanparameter,
            userlocation,
        })
    }

    /// 拼回 queryString。
    ///
    /// 字段顺序与 AC 下发的一致（wlanuserip / wlanacname / nasip /
    /// wlanparameter / url / userlocation）：`login` 提交时会整串做
    /// `double_encode`，顺序不同多半也能过，但没必要赌。
    ///
    /// `url` 只是认证成功后的跳转目标，服务端不校验；用探针那一路的地址，
    /// 与实际认证时下发的一模一样。
    pub fn query_string(&self, ip: &str) -> String {
        format!(
            "wlanuserip={}&wlanacname={}&nasip={}&wlanparameter={}&url=http://223.5.5.5/&userlocation={}",
            ip, self.wlanacname, self.nasip, self.wlanparameter, self.userlocation
        )
    }

    pub fn load() -> Option<Self> {
        let text = std::fs::read_to_string(nas_cache_path()?).ok()?;
        let cache: Self = serde_json::from_str(text.trim()).ok()?;
        // 手工改坏的文件不该被当成"有缓存"用
        if cache.wlanacname.is_empty()
            || cache.nasip.is_empty()
            || !is_usable_mac(&cache.wlanparameter)
        {
            return None;
        }
        Some(cache)
    }

    pub fn save(&self) {
        let Some(path) = nas_cache_path() else {
            return;
        };
        if let Ok(text) = serde_json::to_string(self) {
            // 写失败不影响登录：大不了下次多等一次探针
            let _ = std::fs::write(path, text);
        }
    }
}

/// 缓存命中时的结论。
pub enum CachedProbe {
    /// 门户已经报在线，不必登录
    Online,
    /// 可以跳过探针，直接用这份会话去认证
    Session(PortalSession),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheMiss {
    NoIp,
    PortalUnreachable,
}

/// 尝试用缓存的 NAS 参数构造会话，**跳过四路探针**。
///
/// 返回 `None` 表示现在还不能用缓存（链路不通、或本机还没拿到 IP）——调用方
/// 应回到原来的 `probe()` 流程。开机第一遍通常就是这种情况，所以调用方**应当
/// 在每轮循环开头都试一次**，而不是只试开头那一次。
///
/// 两个前置条件都必要：
/// - `local_ip_for`：没有地址就拼不出 wlanuserip；
/// - `portal_tcp_reachable`：**只看 IP 不够**。手动断开无线后，网卡仍会挂着
///   旧地址，这时 IP 查得到、链路却是不通的。2026-11-20 17:01 实测就踩了这个
///   坑：缓存在死链路上抢跑，提交必然失败，还白白清掉了一次缓存。
///
/// 过了这两关再问一次门户 API（一次 IP 直连，实测 8~566ms）：只有它能回答
/// "是不是已经在线"。少了这一步，在线状态下会重复提交认证；login 虽然是幂等
/// 的，但没必要冒这个险。
pub fn cached_session(
    cache: &NasCache,
    portal_host: &str,
) -> std::result::Result<CachedProbe, CacheMiss> {
    let ip = local_ip_for(portal_host).ok_or(CacheMiss::NoIp)?;
    if !portal_tcp_reachable(portal_host) {
        return Err(CacheMiss::PortalUnreachable);
    }
    let client = PortalClient::new(portal_host, 80);
    if let Ok(info) = client.online_info(None) {
        if info.is_online() {
            return Ok(CachedProbe::Online);
        }
    }
    Ok(CachedProbe::Session(PortalSession {
        query_string: cache.query_string(&ip),
        access_ip: ip,
        access_mac: cache.wlanparameter.clone(),
        user_index: String::new(),
    }))
}

/// 登录成功后记录本次用到的参数，供下次开机跳过探针。
pub fn remember_session(session: &PortalSession) {
    if let Some(cache) = NasCache::from_query_string(&session.query_string) {
        cache.save();
    }
}

/// 登录失败时丢弃缓存，让调用方回到探针重新取参数。
pub fn forget_session() {
    if let Some(path) = nas_cache_path() {
        if std::fs::remove_file(&path).is_ok() {
            crate::logx::write("SESSION", "已清除接入参数缓存");
        }
    }
}

/// URL 里缺少 `mac` 参数时的占位值（认证页 JS 的硬编码默认值）。
pub const DEFAULT_MAC_HINT: &str = "111111111";

/// 取「MAC 提示」：优先用 queryString 里的 `mac`，缺失就用占位值。
///
/// 注意不是 `wlanparameter`。认证页 JS 读的是 `mac` 这个键
/// （login_bch.js:754-756），我们的 queryString 里从来没有它。
pub fn password_mac_hint(query_string: &str) -> String {
    extract_param(query_string, "mac")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_MAC_HINT.to_string())
}

/// 组装真正要送去加密的明文。
///
/// 这是整个协议里最反直觉的一步，依据认证页自己的代码：
///
/// ```js
/// // login_bch.js:767
/// var passwordMacTemp = password + ">" + macStringTemp;
/// // AuthInterFace.js:183
/// function encryptedPassword(password){
///     var passwordEncode = password.split("").reverse().join("");  // 先整体反转
///     RSAUtils.setMaxDigits(400);
///     var key = new RSAUtils.getKeyPair(exp, "", mod);
///     return RSAUtils.encryptedString(key, passwordEncode);
/// }
/// ```
///
/// 也就是说：**加密的不是密码，而是「密码>MAC提示」反转后的字符串**。
/// 只加密密码会让服务端解出残缺内容，报「用户不存在或者密码错误」。
/// 密码只允许半角可打印字符。
///
/// 裸 RSA 按 `char as u8` 取字节，非 ASCII 字符会被静默截断（"密码" → 两个控制字节），
/// 结果是门户报"密码错误"而用户完全看不出原因。这里提前拒绝，不发任何请求。
pub fn validate_password(password: &str) -> Result<()> {
    if !password.is_ascii() {
        return Err(EportalError::Input(
            "密码只能使用半角字符（不能含中文或全角符号）".into(),
        ));
    }
    Ok(())
}

pub fn password_plaintext(password: &str, query_string: &str) -> String {
    let joined = format!("{}>{}", password, password_mac_hint(query_string));
    joined.chars().rev().collect()
}

/// MAC 是否可用：格式正确且不是全零。
///
/// 实测：AC 在部分劫持场景下会把 `wlanparameter` 填成 `00-00-00-00-00-00`，
/// 服务端靠这个字段定位接入设备，全零就会报「用户不存在或者密码错误」。
pub fn is_usable_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split('-').collect();
    if parts.len() != 6
        || !parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return false;
    }
    mac.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .any(|c| c != '0')
}

/// 读本机网卡 MAC（`xx-xx-xx-xx-xx-xx`）。
///
/// 用系统自带的 `getmac`，避免引入网卡枚举的系统 API；
/// 输出里的 MAC 格式与语言无关，直接按模式扫即可。
pub fn local_mac() -> Option<String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new(crate::system_tool("getmac.exe").ok()?)
        .args(["/fo", "csv", "/nh"])
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW，避免 GUI 模式闪黑框
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);

    // 关键：`getmac` 会把所有网卡都列出来，包括「媒体已断开连接」的。
    // 实测本机第一行是 02-00-00-00-00-02（未连接），第二行才是真正在用的
    // 02-00-00-00-00-01。取第一个就会拿到一张废网卡的地址。
    //
    // 只有「已连接」的网卡那行才会带 `\Device\Tcpip_{GUID}` 绑定，
    // 而断开的行写的是本地化文案（如「媒体已断开连接」）。
    // 所以按 `Tcpip_` 过滤，与系统语言无关。
    let mut fallback: Option<String> = None;
    for line in text.lines() {
        let Some(mac) = line
            .split(['"', ','])
            .map(str::trim)
            .find(|t| is_usable_mac(t))
        else {
            continue;
        };
        let mac = mac.to_ascii_lowercase();
        if line.contains("Tcpip_") {
            return Some(mac); // 已连接且绑定了 TCP/IP，优先
        }
        fallback.get_or_insert(mac);
    }
    fallback
}

/// 按本机 IPv4 地址反查同一张网卡的 MAC。
///
/// `local_mac()` 走 `getmac`，只能拿到「所有已连接网卡」的列表再取第一个。
/// 有线 + 无线同时在线时，IP 是路由选出来的那张网卡，MAC 却可能来自另一张，
/// 拼出来的 `wlanuserip` / `wlanparameter` 在服务端对不上，而服务端对此的报错是
/// 「用户不存在或者密码错误」—— 完全没有排查线索。所以按 IP 反查。
fn mac_for_ip(ip: &str) -> Option<String> {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let target: Ipv4Addr = ip.parse().ok()?;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;

    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u8> = Vec::new();
    // 缓冲区不够时 API 会把 size 改成实际需要的大小，按新值重来一次即可
    let mut filled = false;
    for _ in 0..2 {
        buf.resize(size as usize, 0);
        // SAFETY: buf 长度已按 size 调整；API 只在容量不足时改写 size，不会越界写入。
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if ret == 0 {
            filled = true;
            break;
        }
        if ret != ERROR_BUFFER_OVERFLOW {
            return None;
        }
    }
    // 两次都溢出说明网卡在这期间还在增加：宁可放弃，也不要拿一个
    // 没被 API 填满的缓冲区当链表遍历——那是越界读。
    if !filled {
        return None;
    }

    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        // SAFETY: cur 来自 GetAdaptersAddresses 填好的缓冲，非空检查在循环条件里；引用只在本轮使用。
        let adapter = unsafe { &*cur };
        let mut unicast = adapter.FirstUnicastAddress;
        while !unicast.is_null() {
            // SAFETY: unicast 是链表节点，非空检查在循环条件里；引用只在本次迭代内有效。
            let ua = unsafe { &*unicast };
            // 先判空再解引用：链表节点与 SOCKADDR 都由 API 在 buf 内构造，引用只在本次迭代内使用。
            if ua.Address.lpSockaddr.is_null() {
                unicast = ua.Next;
                continue;
            }
            // SAFETY: 上面已确认 lpSockaddr 非空，sa_family 为 AF_INET 时才能按 SOCKADDR_IN 读。
            unsafe {
                let sa = &*ua.Address.lpSockaddr;
                if sa.sa_family == AF_INET {
                    let sin = &*(ua.Address.lpSockaddr as *const SOCKADDR_IN);
                    let addr = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
                    if addr == target && adapter.PhysicalAddressLength == 6 {
                        let a = &adapter.PhysicalAddress;
                        return Some(format!(
                            "{:02x}-{:02x}-{:02x}-{:02x}-{:02x}-{:02x}",
                            a[0], a[1], a[2], a[3], a[4], a[5]
                        ));
                    }
                }
            }
            unicast = ua.Next;
        }
        cur = adapter.Next;
    }
    None
}

/// 取本机 MAC：优先按 IP 反查（保证和 wlanuserip 同源），失败再退回第一个活跃网卡
pub fn local_mac_for(ip: &str) -> Option<String> {
    mac_for_ip(ip).or_else(local_mac)
}

/// 把 Location 里占位的 `wlanparameter` 换成真实 MAC。
fn repair_mac_in_location(location: &str) -> String {
    let Some((head, qs)) = location.split_once('?') else {
        return location.to_string();
    };
    let current = extract_param(qs, "wlanparameter").unwrap_or_default();
    if is_usable_mac(&current) {
        return location.to_string();
    }
    // 用 location 里的 wlanuserip 反查 MAC，保证两个参数指向同一张网卡
    let ip = extract_param(qs, "wlanuserip").unwrap_or_default();
    let Some(mac) = local_mac_for(&ip) else {
        crate::trace!(
            "PROBE",
            "wlanparameter={:?} 不是有效 MAC，且读不到本机网卡地址",
            current
        );
        return location.to_string();
    };
    let mut rebuilt = String::with_capacity(qs.len());
    for (i, pair) in qs.split('&').enumerate() {
        if i > 0 {
            rebuilt.push('&');
        }
        match pair.split_once('=') {
            Some(("wlanparameter", _)) => {
                rebuilt.push_str("wlanparameter=");
                rebuilt.push_str(&mac);
            }
            _ => rebuilt.push_str(pair),
        }
    }
    crate::trace!(
        "PROBE",
        "wlanparameter={:?} 是占位值，已换成本机 MAC {}",
        current,
        mac
    );
    format!("{}?{}", head, rebuilt)
}

// ---------------------------------------------------------------------------
// 错误类型
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum EportalError {
    /// portal 不可达（不在校园网 / 已在线无劫持）
    Unreachable(String),
    /// 请求成功但响应不是合法 JSON
    BadResponse(String),
    /// 服务端明确返回失败（`result=fail`），或复核期间一直拿不到可用响应。
    ///
    /// 两者都不该动会话：密码错重试无意义，空响应时账号往往已经在线。
    Rejected(String),
    /// 认证已被受理，但门户在复核窗口内一直回 `wait`（"用户信息不完整"）。
    ///
    /// 这才是可以注销重登的那一类：会话在服务端建了却没认全。
    /// 2026-12-03 20:59 现场：提交返回 success、12 次 `wait`、注销后重登
    /// 两次就通过。注意**不能**把"一直拿不到响应"也算进来——那种情况账号
    /// 通常已经在线，注销反而会把好会话踢掉。
    NotReady(String),
    /// 本地逻辑错误（编码、加密等）
    Internal(String),
    /// 本地输入不合法（密码含非 ASCII 字符等），不发起任何请求
    Input(String),
}

fn verify_error_is_fatal(error: &EportalError) -> bool {
    matches!(error, EportalError::Unreachable(_))
}

impl std::fmt::Display for EportalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EportalError::Unreachable(s) => write!(f, "门户不可达：{}", s),
            EportalError::BadResponse(s) => write!(f, "响应异常：{}", s),
            EportalError::Rejected(s) => write!(f, "{}", s),
            EportalError::NotReady(s) => write!(f, "{}", s),
            EportalError::Internal(s) => write!(f, "内部错误：{}", s),
            EportalError::Input(s) => write!(f, "{}", s),
        }
    }
}

/// 把服务端原文翻成「看完知道下一步做什么」的一句话。
///
/// eportal 的 message 千奇百怪，有时是英文错误码、有时只说"认证失败"。
/// 这里只做归因不做猜测：认不出来的原样返回，并标注这是服务端说的。
fn friendly(message: &str) -> String {
    let m = message.trim();
    if m.is_empty() {
        return "登录失败，服务端没有给出原因".to_string();
    }
    let hit = |keys: &[&str]| keys.iter().any(|k| m.contains(k));

    if hit(&["终端", "在线数", "上限", "超过最大", "已达最大", "设备数", "同时在线"]) {
        return "该账号在线设备已达上限。请先在其它设备上注销，或等空闲会话自动过期后再试"
            .to_string();
    }
    if hit(&["已在线", "已经登录", "重复登录"]) {
        return "该账号已在其它设备登录。若确认不是本人操作，请到自助服务强制下线后再试"
            .to_string();
    }
    if hit(&["停机", "欠费", "余额", "已过期", "暂停"]) {
        return format!("账号状态异常（{}），请到自助服务处理后再试", m);
    }
    if hit(&["验证码", "validCode", "validcode"]) {
        return "该账号需要验证码，请点「打开认证页」手动登录一次".to_string();
    }
    if hit(&["密码", "用户不存在", "账号不存在", "用户名", "ldap"]) {
        return "账号或密码不正确，请检查后重试".to_string();
    }
    format!("{}（服务端原文）", m)
}

impl std::error::Error for EportalError {}

pub type Result<T> = std::result::Result<T, EportalError>;

// ---------------------------------------------------------------------------
// 裸 RSA：实测不是 PKCS#1 填充，明文补零后直接模幂
// ---------------------------------------------------------------------------

/// 对应 `security.js` 的 `RSAUtils.encryptedString`。
///
/// 与标准 RSA 的区别：
/// - 没有 PKCS#1 v1.5 填充头，明文直接补零到 `chunk` 的整数倍
/// - 每块按**小端字节序**解释成大整数
/// - 输出 hex，多块之间用空格分隔
pub fn drcom_rsa(plain: &str, modulus_hex: &str, exponent_hex: &str) -> Result<String> {
    // 第二道防线：下面按 `char as u8` 取字节，非 ASCII 会被静默截断成错误明文。
    // login() 入口已经拦过一次，这里再兜住未来绕过 login 的直接调用。
    if !plain.is_ascii() {
        return Err(EportalError::Input(
            "密码只能使用半角字符（不能含中文或全角符号）".into(),
        ));
    }
    let m = BigUint::parse_bytes(modulus_hex.as_bytes(), 16)
        .ok_or_else(|| EportalError::Internal("modulus 不是合法 hex".into()))?;
    let e = BigUint::parse_bytes(exponent_hex.as_bytes(), 16)
        .ok_or_else(|| EportalError::Internal("exponent 不是合法 hex".into()))?;

    let bits = m.bits();
    if bits < 32 {
        return Err(EportalError::Internal("modulus 太短".into()));
    }
    let chunk = (2 * (bits.div_ceil(16) - 1)) as usize;
    if chunk == 0 {
        return Err(EportalError::Internal("chunk 计算异常".into()));
    }

    let mut data: Vec<u8> = plain.chars().map(|c| c as u32 as u8).collect();
    while data.len() % chunk != 0 {
        data.push(0);
    }

    let mut out: Vec<String> = Vec::new();
    for block in data.chunks(chunk) {
        let n = BigUint::from_bytes_le(block);
        let c = n.modpow(&e, &m);
        out.push(c.to_str_radix(16));
    }
    Ok(out.join(" "))
}

// ---------------------------------------------------------------------------
// URL 编码
// ---------------------------------------------------------------------------

/// 等价于 JS 的 `encodeURIComponent`（保留 `A-Za-z0-9-_.!~*'()`）
pub fn encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        let safe = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// 提交 form 时的双重编码（`login_bch.js:678`）
pub fn double_encode(qs: &str) -> String {
    encode_component(&encode_component(qs))
}

// ---------------------------------------------------------------------------
// 客户端
// ---------------------------------------------------------------------------

pub struct PortalClient {
    base: String,
    agent: ureq::Agent,
    /// 认证页下发的一次性会话 Cookie（JSESSIONID 之类），照浏览器行为带上
    cookie: std::sync::Mutex<String>,
}

impl PortalClient {
    pub fn new(host: &str, port: u16) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .user_agent(UA)
            .build();
        Self {
            base: format!("http://{}:{}{}", host, port, INTERFACE_PATH),
            agent,
            cookie: std::sync::Mutex::new(String::new()),
        }
    }

    fn cookie_header(&self) -> Option<String> {
        let c = self.cookie.lock().ok()?.clone();
        if c.is_empty() {
            None
        } else {
            Some(c)
        }
    }

    fn remember_cookie(&self, resp: &ureq::Response) {
        let Some(raw) = resp.header("set-cookie") else {
            return;
        };
        let Some(pair) = raw.split(';').next().map(str::trim) else {
            return;
        };
        if pair.is_empty() {
            return;
        }
        // 同名 Cookie 只保留最新的一个。
        // 早前是「不重复就追加」，结果每次轮询都拿到新的 JSESSIONID 并堆进
        // Cookie 头里 —— 一轮 8 次复核就带 8 个会话 ID，服务端取哪个全看运气。
        let name = pair.split('=').next().unwrap_or("");
        if let Ok(mut jar) = self.cookie.lock() {
            if jar.is_empty() {
                *jar = pair.to_string();
            } else {
                let prefix = format!("{}=", name);
                let mut parts: Vec<String> = jar
                    .split("; ")
                    .filter(|p| !p.starts_with(&prefix))
                    .map(str::to_string)
                    .collect();
                parts.push(pair.to_string());
                *jar = parts.join("; ");
            }
        }
    }

    /// 像浏览器那样先打开认证页，让服务端建立会话并下发 Cookie。
    ///
    /// 失败不致命：有些状态下页面直接 302，不带 Set-Cookie 也能继续。
    pub fn warm_up(&self, qs: &str) -> bool {
        let started = std::time::Instant::now();
        let host_port = self
            .base
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or(DEFAULT_PORTAL_HOST)
            .to_string();
        let url = format!("http://{}{}?{}", host_port, INDEX_PATH, qs);
        crate::trace!("SESSION", "GET {}", url);
        let mut req = self.agent.get(&url);
        if let Some(c) = self.cookie_header() {
            req = req.set("Cookie", &c);
        }
        match req.call() {
            Ok(resp) => {
                let code = resp.status();
                self.remember_cookie(&resp);
                // 认证页实测 59KB，这里只需要判断有没有 queryString，
                // 但响应体来自不可信的校园网中间设备，不能无上限读进内存
                let mut body = String::new();
                use std::io::Read;
                let _ = resp
                    .into_reader()
                    .take(MAX_PAGE_BYTES)
                    .read_to_string(&mut body);
                crate::trace!(
                    "SESSION",
                    "认证页 HTTP {} / {} 字节，含 queryString={}（含正文 {}ms）",
                    code,
                    body.len(),
                    body.contains("queryString"),
                    started.elapsed().as_millis()
                );
                // 只记"有没有 Cookie"，不记内容：JSESSIONID 之类是会话凭据，
                // 日志是要发给别人排障的，不能顺带把会话一起交出去。
                if self.cookie_header().is_some() {
                    crate::trace!(
                        "SESSION",
                        "认证页下发了会话 Cookie（内容不记录，热身合计 {}ms）",
                        started.elapsed().as_millis()
                    );
                }
                true
            }
            Err(ureq::Error::Status(code, resp)) => {
                self.remember_cookie(&resp);
                crate::trace!("SESSION", "认证页 HTTP {}（非致命，继续）", code);
                true
            }
            Err(e) => {
                crate::trace!("SESSION", "认证页不可达：{}（非致命，继续）", e);
                false
            }
        }
    }

    fn post_form(&self, method: &str, body: &str) -> Result<String> {
        let url = format!("{}?method={}", self.base, method);
        let mut req = self.agent.post(&url).set(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=UTF-8",
        );
        if let Some(c) = self.cookie_header() {
            req = req.set("Cookie", &c);
        }
        match req.send_string(body) {
            Ok(resp) => {
                self.remember_cookie(&resp);
                resp.into_string()
                    .map_err(|e| EportalError::BadResponse(e.to_string()))
            }
            Err(ureq::Error::Status(_, resp)) => {
                self.remember_cookie(&resp);
                resp.into_string()
                    .map_err(|e| EportalError::BadResponse(e.to_string()))
            }
            Err(e) => Err(EportalError::Unreachable(e.to_string())),
        }
    }

    fn get(&self, method: &str) -> Result<String> {
        let url = format!("{}?method={}", self.base, method);
        let mut req = self.agent.get(&url);
        if let Some(c) = self.cookie_header() {
            req = req.set("Cookie", &c);
        }
        match req.call() {
            Ok(resp) => {
                self.remember_cookie(&resp);
                resp.into_string()
                    .map_err(|e| EportalError::BadResponse(e.to_string()))
            }
            Err(ureq::Error::Status(_, resp)) => {
                self.remember_cookie(&resp);
                resp.into_string()
                    .map_err(|e| EportalError::BadResponse(e.to_string()))
            }
            Err(e) => Err(EportalError::Unreachable(e.to_string())),
        }
    }

    /// 取页面配置：RSA 公钥、验证码开关、公告
    ///
    /// 日志里分开记「往返」和「解析」：这两行之间的时间差如果远大于解析耗时，
    /// 说明时间花在写日志或线程被抢占上，不是服务端慢。2026-11-22 19:20 的日志
    /// 里这两行之间隔了 36ms，但历史样本出现过 438/463ms，必须先分清再动手。
    pub fn page_info(&self, qs: &str) -> Result<PageInfo> {
        let body = format!("queryString={}", double_encode(qs));
        let round_trip_started = std::time::Instant::now();
        let raw = self.post_form("pageInfo", &body)?;
        let round_trip_ms = round_trip_started.elapsed().as_millis();
        crate::trace!(
            "PAGEINFO",
            "响应 {} 字节（往返 {}ms）: {}",
            raw.len(),
            round_trip_ms,
            truncate(&raw, 220)
        );
        let parse_started = std::time::Instant::now();
        let info = serde_json::from_str::<PageInfo>(&raw)
            .map_err(|e| EportalError::BadResponse(format!("{} | {}", e, truncate(&raw, 200))))?;
        let parse_ms = parse_started.elapsed().as_millis();
        crate::trace!(
            "PAGEINFO",
            "passwordEncrypt={} exponent={} modulus={}chars validCode={}（解析 {}ms）",
            info.password_encrypt.as_deref().unwrap_or("-"),
            info.public_key_exponent.as_deref().unwrap_or("-"),
            info.public_key_modulus.as_ref().map(|m| m.len()).unwrap_or(0),
            if info.valid_code_url.as_deref().unwrap_or("").is_empty() { "无" } else { "有" },
            parse_ms
        );
        Ok(info)
    }

    /// 查在线状态（只读，不影响上网）
    pub fn online_info(&self, user_index: Option<&str>) -> Result<OnlineInfo> {
        let raw = match user_index {
            Some(ui) if !ui.is_empty() => {
                let body = format!("userIndex={}", encode_component(ui));
                self.post_form("getOnlineUserInfo", &body)?
            }
            _ => self.get("getOnlineUserInfo")?,
        };
        let info = parse_online_body(&raw)?;
        // 成功时 message 恒为「获取用户信息成功」，属于噪声，不占日志版面
        let detail = if info.is_online() {
            String::new()
        } else {
            format!(" message={}", info.message.as_deref().unwrap_or("-"))
        };
        crate::trace!(
            "STATUS",
            "result={}{} userId={} ip={} service={}",
            info.result.as_deref().unwrap_or("-"),
            detail,
            info.user_id.as_deref().unwrap_or("-"),
            info.user_ip.as_deref().unwrap_or("-"),
            info.service.as_deref().unwrap_or("-")
        );
        Ok(info)
    }

    /// 登录。注意：**不要**在失败后连续重试，会顶掉正确会话。
    pub fn login(
        &self,
        username: &str,
        password: &str,
        operator: Operator,
        session: &PortalSession,
    ) -> Result<LoginReport> {
        validate_password(password)?;
        let warm_started = std::time::Instant::now();
        self.warm_up(&session.query_string);
        let warm_ms = warm_started.elapsed().as_millis();
        let page_started = std::time::Instant::now();
        let info = self.page_info(&session.query_string)?;
        let page_ms = page_started.elapsed().as_millis();

        crate::trace!(
            "LOGIN",
            "准备提交 userId={} service={}({}) qs长度={}（热身 {}ms / pageInfo 合计 {}ms）",
            username,
            operator.code(),
            operator.label(),
            session.query_string.len(),
            warm_ms,
            page_ms
        );

        let (payload_pwd, encrypt_flag) = if info.needs_encrypt() {
            let modulus = info
                .public_key_modulus
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| EportalError::Internal("服务端要求加密但未返回公钥".into()))?;
            let exponent = info.public_key_exponent.as_deref().unwrap_or("10001");
            let plain = password_plaintext(password, &session.query_string);
            let rsa_started = std::time::Instant::now();
            let enc = drcom_rsa(&plain, modulus, exponent)?;
            let rsa_ms = rsa_started.elapsed().as_millis();
            crate::trace!(
                "RSA",
                "明文 {} 字符（reverse(密码>MAC提示{})）→ 密文 {} 字符 / {} 块（RSA {}ms）",
                plain.chars().count(),
                password_mac_hint(&session.query_string),
                enc.len(),
                enc.split(' ').count(),
                rsa_ms
            );
            (enc, "true")
        } else {
            (password.to_string(), "false")
        };

        let body = format!(
            "userId={}&password={}&service={}&queryString={}&operatorPwd=&operatorUserId=&validcode=&passwordEncrypt={}",
            encode_component(username),
            encode_component(&payload_pwd),
            operator.code(),
            double_encode(&session.query_string),
            encrypt_flag,
        );

        let submit_started = std::time::Instant::now();
        let raw = self.post_form("login", &body)?;
        let submit_ms = submit_started.elapsed().as_millis();
        let report: LoginReport = serde_json::from_str(&raw)
            .map_err(|e| {
                // 不把原始响应整段写进日志：成功响应里带 userIndex（注销凭据），
                // 解析失败时也可能是被网关换成的页面。只留长度和解析错误。
                crate::logx::error(
                    "LOGIN",
                    &format!("响应无法解析（{} 字节，提交 {}ms）：{}", raw.len(), submit_ms, e),
                );
                EportalError::BadResponse(format!("{} | {} 字节响应", e, raw.len()))
            })?;
        crate::trace!(
            "LOGIN",
            "响应 result={} 有 userIndex={} message={}（提交 {}ms）",
            report.result.as_deref().unwrap_or("-"),
            report.user_index.as_deref().is_some_and(|s| !s.is_empty()),
            report.message.as_deref().unwrap_or("-"),
            submit_ms
        );

        if report.accepted() {
            Ok(report)
        } else {
            let raw = report.message();
            crate::logx::write("LOGIN", &format!("服务端原文：{}", raw));
            Err(EportalError::Rejected(friendly(&raw)))
        }
    }

    /// 注销。会让当前设备立刻断网，但**不锁账号**，随后可立即重新登录。
    pub fn logout(&self, user_index: &str) -> Result<LoginReport> {
        // userIndex 是注销凭据：日志里只留长度，够定位问题即可。
        crate::trace!("LOGOUT", "请求注销（userIndex {} 字符）", user_index.len());
        let body = format!("userIndex={}", encode_component(user_index));
        let raw = self.post_form("logout", &body)?;
        let report: LoginReport = serde_json::from_str(&raw).map_err(|e| {
            EportalError::BadResponse(format!("{} | {} 字节响应", e, raw.len()))
        })?;
        crate::trace!(
            "LOGOUT",
            "响应 result={} message={}",
            report.result.as_deref().unwrap_or("-"),
            report.message.as_deref().unwrap_or("-")
        );
        if report.accepted() {
            Ok(report)
        } else {
            Err(EportalError::Rejected(report.message()))
        }
    }

    /// 轮询复核登录结果。
    ///
    /// 实测：`login` 返回 success 后 1 秒内查会拿到 `wait`，约 2 秒才变 `success`，
    /// 所以要重试，不能查一次就下结论。
    /// 第一次查询**不等待**：`login` 受理后立刻问一次是免费的（门户 API 在校园内网，
    /// 单次 10~20ms），而且能把"其实已经好了"的情况提前 500ms 收工。原实现先睡
    /// 1 秒再查，等于无论快慢都先交 1 秒过路费。
    ///
    /// 整轮有**绝对时间上限**（`VERIFY_BUDGET`）：单次请求本身还有 6 秒超时，
    /// 只按次数循环的话 12 次 × 6 秒 + 11 次间隔 ≈ 77 秒，开机流程会像卡死一样。
    pub fn wait_until_online(
        &self,
        username: &str,
        user_index: Option<&str>,
        attempts: u32,
        interval: Duration,
    ) -> Result<OnlineInfo> {
        let mut last = OnlineInfo::default();
        // 门户返回的 userId 不带运营商后缀；调用方传进来的可能带（老配置、粘贴输入）。
        // 两边都按纯学号比较，否则明明登录成功也会在这里被判失败。
        let expected = crate::bare_user_id(username);
        let deadline = std::time::Instant::now() + VERIFY_BUDGET;
        let verify_started = std::time::Instant::now();
        let mut errors = 0u32;
        let mut bad_responses = 0u32;
        for i in 0..attempts {
            if i > 0 {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                std::thread::sleep(interval.min(left));
            }
            if std::time::Instant::now() >= deadline {
                crate::trace!("VERIFY", "复核超出总预算，提前收工");
                break;
            }
            match self.online_info(user_index) {
                Ok(info) => {
                    errors = 0;
                    bad_responses = 0;
                    crate::trace!(
                        "VERIFY",
                        "第 {}/{} 次 result={} message={}（复核 {}ms）",
                        i + 1,
                        attempts,
                        info.result.as_deref().unwrap_or("-"),
                        info.message.as_deref().unwrap_or("-"),
                        verify_started.elapsed().as_millis()
                    );
                    if info.is_online()
                        && info.user_id.as_deref().map(crate::bare_user_id) == Some(expected)
                    {
                        return Ok(info);
                    }
                    if info.result.as_deref() == Some("fail") {
                        return Err(EportalError::Rejected(friendly(
                            &info.message.unwrap_or_default(),
                        )));
                    }
                    last = info;
                }
                Err(e) => {
                    let fatal = verify_error_is_fatal(&e);
                    last.message = Some(e.to_string());
                    match e {
                        EportalError::Unreachable(_) => {
                            debug_assert!(fatal);
                            bad_responses = 0;
                            // 连续 3 次连不上就别再硬等了：链路已经断，多等只是拖慢退出。
                            errors += 1;
                            if errors >= 3 {
                                crate::trace!("VERIFY", "连续 {} 次连不上门户，停止复核", errors);
                                break;
                            }
                        }
                        // Input 不会从复核路径产生（只来自 login 入口的密码校验），归入本地错误一类即可
                        EportalError::BadResponse(_) | EportalError::Internal(_) | EportalError::Input(_) => {
                            debug_assert!(!fatal);
                            errors = 0;
                            // login 已受理后门户会短暂返回空体/非 JSON；这时继续等，
                            // 但 6 次后停止，仍受 VERIFY_BUDGET 的绝对上限约束。
                            bad_responses += 1;
                            if bad_responses >= 6 {
                                crate::trace!("VERIFY", "连续 {} 次响应异常，停止复核", bad_responses);
                                break;
                            }
                        }
                        rejected @ (EportalError::Rejected(_) | EportalError::NotReady(_)) => {
                            return Err(rejected);
                        }
                    }
                }
            }
        }
        crate::trace!(
            "VERIFY",
            "复核结束：尝试 {} 次 / 连不上 {} 次 / 响应异常 {} 次 / 合计 {}ms",
            attempts,
            errors,
            bad_responses,
            verify_started.elapsed().as_millis()
        );
        // 只有「门户明确回 wait」才归到 NotReady——那种情况是会话在服务端
        // 建了但认不全，注销重登往往有效。复核期一直拿到空响应/坏响应则不同：
        // 2026-12-05 00:00 现场，6 次空响应判失败后探测发现账号**其实已在线**，
        // 这时去注销等于把一条好会话踢掉，不能算自愈。
        let waiting = last.result.as_deref() == Some("wait");
        let message = last.message.unwrap_or_else(|| "状态未知".into());
        Err(if waiting {
            EportalError::NotReady(format!("复核未通过：{}", message))
        } else {
            EportalError::Rejected(format!("复核未通过：{}", message))
        })
    }
}

// ---------------------------------------------------------------------------
// 本机地址
// ---------------------------------------------------------------------------

/// 取本机到门户所在网段的出口 IP。
///
/// 用 UDP `connect` 让系统选路，不会真的发包，也无需 DNS。
pub fn local_ip_for(portal_host: &str) -> Option<String> {
    use std::net::UdpSocket;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect((portal_host, 80)).ok()?;
    let addr = socket.local_addr().ok()?;
    let ip = addr.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some(ip.to_string())
}

/// 湖北工业大学接入设备的固定参数，只在「拿不到 queryString、必须自己拼」时使用。
///
/// `NASIP` 是 NAS 设备地址，`USERLOCATION` 是交换机机架端口位置。这两个值跟着
/// 物理接入点走：换一栋楼、换一台 NAS 就可能不同。好在服务端对它们的校验很松
/// （实测 `wlanparameter` 用手机 MAC 配电脑 IP 也能过），所以这里只作为兜底。
/// 真遇到换了设备的场景，改这两个常量即可，不必翻格式串。
const NASIP_FALLBACK: &str = "10.253.0.17";
const USERLOCATION_FALLBACK: &str = "ethtrunk/3:3946.0";

/// 自行拼接入参数。
///
/// 背景：注销后校园网的 302 有时不带 `Location`，`/eportal/` 又直接返 200，
/// 两条路都拿不到 queryString。实测服务端对 `wlanparameter` 校验很松
/// （用手机 MAC 配电脑 IP 也能过），所以用本机 IP 拼一份即可。
pub fn build_query_string(ip: &str, mac: &str) -> String {
    format!(
        "wlanuserip={}&wlanacname=logic&nasip={}&wlanparameter={}\
         &url=http://connectivitycheck.gstatic.com/generate_204\
         &userlocation={}",
        ip, NASIP_FALLBACK, mac, USERLOCATION_FALLBACK
    )
}

// ---------------------------------------------------------------------------
// 探针
// ---------------------------------------------------------------------------

/// 探针编号：只用于把同一轮的各路日志串起来，不参与判断。
static PROBE_SEQ: AtomicU32 = AtomicU32::new(0);

/// 整轮没发出并发探测、又没超过这个时间，就不写分段汇总。
///
/// 界面每 30 秒探一次，在线时第一阶段就返回了；给这种正常心跳再加一行日志
/// 没有诊断价值，反而会和认证过程抢同一把日志锁。
const PROBE_TRACE_MIN_MS: u128 = 150;

/// 单路探测的时间点，全部相对本轮开始，单位毫秒。
///
/// 以前只有"该路耗时"，它从提交线程前就开始计时，把线程创建、排队、请求和
/// 日志写入混在一起，分不清慢在网络上还是调度上。这里把线程开始、请求开始、
/// 请求结束和主线程收到四个点分开记。
#[derive(Default)]
struct LaneTrace {
    host: String,
    thread_ms: Option<u128>,
    request_ms: Option<u128>,
    done_ms: Option<u128>,
    recv_ms: Option<u128>,
}

impl LaneTrace {
    /// 日志里的单路摘要：偏移量和请求耗时分开写，避免又被加成一个数。
    fn summary(&self) -> String {
        match (self.thread_ms, self.request_ms, self.done_ms) {
            (Some(thread), Some(request), Some(done)) => {
                let recv = match self.recv_ms {
                    Some(ms) => format!("收到 {ms}ms"),
                    None => "未收到".to_string(),
                };
                format!(
                    "{} 线程 {thread}ms / 请求 {}ms / {recv}",
                    self.host,
                    done.saturating_sub(request)
                )
            }
            _ => format!("{} 未返回（已提前结束）", self.host),
        }
    }
}

/// 一轮探测的分段耗时。
///
/// 时间点先在内存里记，最后只输出一行汇总：开机时一次日志写入实测能到上百
/// 毫秒，在发出探针前逐路写日志会把整个探测拖慢半秒（见 0.8.24 冷启动日志
/// 中第一路与第二路 `RAW GET` 相隔 575ms）。
struct ProbeTrace {
    seq: u32,
    started: std::time::Instant,
    /// 网络就绪检查
    ready_ms: u128,
    /// 门户 API 查询
    portal_ms: u128,
    /// 构建 HTTP agent、准备四路参数（不含线程创建）
    prep_ms: u128,
    /// 四路线程提交完成
    spawn_ms: u128,
    /// 第一个结果送达主线程
    first_ms: Option<u128>,
    lanes: Vec<LaneTrace>,
}

impl ProbeTrace {
    fn new(seq: u32, started: std::time::Instant) -> Self {
        Self {
            seq,
            started,
            ready_ms: 0,
            portal_ms: 0,
            prep_ms: 0,
            spawn_ms: 0,
            first_ms: None,
            lanes: Vec::new(),
        }
    }

    fn now_ms(&self) -> u128 {
        self.started.elapsed().as_millis()
    }

    /// 汇总文本；日志和测试共用，测试不必去解析真实日志文件。
    fn summary(&self, outcome: &ProbeOutcome, total_ms: u128) -> String {
        let verdict = match outcome {
            ProbeOutcome::Online => "在线",
            ProbeOutcome::Captive(_) => "认证页",
            ProbeOutcome::Unknown(_) => "未知",
        };
        let first = self.first_ms.unwrap_or(total_ms);
        let lanes = self
            .lanes
            .iter()
            .map(LaneTrace::summary)
            .collect::<Vec<_>>()
            .join("；");
        let tail = if lanes.is_empty() {
            String::new()
        } else {
            format!("；{lanes}")
        };
        format!(
            "探针 #{} 分段：就绪 {}ms / 门户API {}ms / 准备 {}ms / 提交 {}ms / 首果 {}ms / 结束 {}ms，结论 {}{}",
            self.seq,
            self.ready_ms,
            self.portal_ms,
            self.prep_ms,
            self.spawn_ms,
            first,
            total_ms,
            verdict,
            tail
        )
    }

    /// 输出本轮汇总；没有并发探测且很快返回时保持安静。
    fn finish(&self, outcome: &ProbeOutcome, total_ms: u128) {
        if self.lanes.is_empty() && total_ms < PROBE_TRACE_MIN_MS {
            return;
        }
        crate::logx::write("PROBE", &self.summary(outcome, total_ms));
    }
}

pub enum ProbeOutcome {
    /// 能上网，没有被劫持
    Online,
    /// 被 302 到认证页，附带完整 Location
    Captive(String),
    /// 全部探针失败
    Unknown(String),
}

/// 探测当前网络状态。
///
/// 三段式，越靠前越不依赖外部条件：
/// 1. **问门户 API**（IP 直连）：能直接拿到「在不在线」，完全不碰 DNS
/// 2. **IP 直连探针**：从 302 的 Location 里取 queryString（认证必需）
/// 3. **域名探针**：仅兜底，可能触发 DNS 超时
///
/// 之所以不用域名打头，是因为实测注销后公网 DNS 不可用，
/// 三个域名探针会依次卡 11 秒，用户要等半分钟才看到结果。
/// 门户的 80 端口当前能不能连上（900 毫秒超时）。
///
/// 只用来否决"自建 queryString"：连不上就说明链路本身不通，这时候把本机 IP
/// 拼成参数去登录没有任何意义，应该退回"网络未就绪"让上层去连无线。
/// 域名形式不做判断，保持原有行为。
/// 只对 IP 字面量生成 TCP 探测目标；域名保持“可达”的旧行为，交给上层 HTTP 判断。
fn portal_probe_addr(host: &str) -> Option<std::net::SocketAddr> {
    use std::net::{IpAddr, SocketAddr};
    host.parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, 80))
}

pub(crate) fn portal_tcp_reachable(host: &str) -> bool {
    use std::net::TcpStream;
    let Some(addr) = portal_probe_addr(host) else {
        return true;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(900)).is_ok()
}

/// 按跳转目标判断结论。
///
/// 只有能明确认出来的才返回结论：认证页 → `Captive`，成功页 → `Online`。
/// 认不出来一律 `None`，由调用方继续探测——把"不认识的 302"当成已在线，
/// 会让自动认证直接跳过，用户上不了网却看到"当前已在线"。
fn classify_location(location: &str) -> Option<ProbeOutcome> {
    let loc = repair_mac_in_location(location);
    if loc.contains("wlanuserip=") || loc.contains("/eportal/index.jsp") {
        return Some(ProbeOutcome::Captive(loc));
    }
    if loc.contains("redirectortosuccess") || loc.contains("success.jsp") {
        return Some(ProbeOutcome::Online);
    }
    if loc.contains("/eportal/") || loc.contains("srun_portal") {
        return Some(ProbeOutcome::Captive(loc));
    }
    None
}

pub fn probe(portal_host: &str) -> ProbeOutcome {
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    let started = std::time::Instant::now();
    let mut trace = ProbeTrace::new(seq, started);
    let outcome = probe_inner(portal_host, &mut trace);
    trace.finish(&outcome, started.elapsed().as_millis());
    outcome
}

fn probe_inner(portal_host: &str, trace: &mut ProbeTrace) -> ProbeOutcome {
    // 网卡还没拿到默认路由时，任何连接都会立刻失败；而下面的域名兜底会等满
    // DNS 超时（实测 15 秒）。开机自启比 Wi-Fi 关联还早时必然踩到这种情况，
    // 白等一轮还不如马上交回上层重试。这一次检查只是 bind + connect，微秒级。
    let step = std::time::Instant::now();
    let ready = local_ip_for(portal_host).is_some();
    trace.ready_ms = step.elapsed().as_millis();
    if !ready {
        crate::trace!("PROBE", "网络未就绪（无默认路由），跳过探针直接重试");
        return ProbeOutcome::Unknown("网络尚未就绪（网卡还没拿到 IP 或默认路由）".to_string());
    }

    // ---------- 阶段 1：问门户 ----------
    let step = std::time::Instant::now();
    let client = PortalClient::new(portal_host, 80);
    let portal = client.online_info(None);
    trace.portal_ms = step.elapsed().as_millis();
    match portal {
        Ok(info) if info.is_online() => {
            crate::trace!("PROBE", "门户报告已在线（无需 DNS）");
            return ProbeOutcome::Online;
        }
        Ok(info) => {
            crate::trace!(
                "PROBE",
                "门户报告未在线 result={} message={}",
                info.result.as_deref().unwrap_or("-"),
                info.message.as_deref().unwrap_or("-")
            );
        }
        Err(e) => {
            crate::trace!("PROBE", "门户 API 不可达：{}", e);
        }
    }

    // 这一段是纯本地准备：建 HTTP agent、拼各路参数。它不碰网络，
    // 但以前和门户查询、线程创建混在一起，慢了也看不出来。
    let prep_started = std::time::Instant::now();
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(4))
        .redirects(0)
        .user_agent(UA)
        .build();

    let mut last_err = String::new();

    // ---------- 阶段 2：裸 TCP 直连探针 ----------
    // 注意：不能用 http://{portal}/eportal/ —— 那是锐捷 SAM+ 的管理员登录页，
    // 永远返回 200，跟学生认证无关。
    // 线程是分离的（提前返回后仍会自行结束），所以这里持有一份自己的字符串，
    // 不能借用入参 `portal_host`。
    let ip_probes: [(String, &'static str); 4] = [
        ("223.5.5.5".to_string(), "/"),
        ("114.114.114.114".to_string(), "/"),
        ("1.1.1.1".to_string(), "/"),
        (portal_host.to_string(), "/eportal/index.jsp"),
    ];
    trace.prep_ms = prep_started.elapsed().as_millis();

    // 不要再把 `generate_204` 类域名并进这一批。
    //
    // 0.8.27 曾把它加成第 5 路并发，想省掉"四路全是 404/200 时白等 3 秒"。
    // 2026-11-20 11:39 实测推翻了前提：认证前 `connect.rom.miui.com/generate_204`
    // 照样回 204（同一刻 223.5.5.5 正被 302 到认证页），本校把这类探测域名
    // 白名单放行了。把 204 当"已在线"会直接跳过登录，用户上不了网还看到"当前在线"。
    // 宁可多等 3 秒，也不能假在线。
    //
    // 注意范围：上面说的是**并发批次**。第三阶段的域名兜底仍把 204 当在线，
    // 因为它用的是 gstatic，不在本校白名单里。2026-12-07 实测（注销后立刻取样）：
    // DNS 解析失败 → 探针 timeout，拿不到 204。见 tools/net-204-auto.cjs。

    // 多路并发，**按完成顺序处理结果**。
    //
    // 以前是并发之后按固定顺序 join 全部线程：某个探针已经拿到可用的认证页，
    // 也要等最慢的一路结束才继续（实测因此多花 3 秒多）。现在每个线程自己把结果
    // 发回来，主线程收到有效结论就立即返回。
    //
    // 不再用 `thread::scope`：作用域退出会隐式等待所有线程，那样"提前返回"是假的。
    // 线程本身有 3 秒连接 + 3 秒读取的上界，提前返回后它们会自行结束。
    //
    // 各路先只在内存里登记，不再逐路写"RAW GET"：开机时单次日志写入实测可达
    // 数百毫秒（0.8.24 冷启动里第一、二路之间隔了 575ms），那几行会把线程创建
    // 拖后半秒，正好落在最敏感的启动路径上。
    for (host, _) in ip_probes.iter() {
        trace.lanes.push(LaneTrace {
            host: host.clone(),
            ..LaneTrace::default()
        });
    }
    let round_started = trace.started;
    let spawn_started = std::time::Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    let mut spawned = 0usize;
    for (idx, (host, path)) in ip_probes.iter().enumerate() {
        let tx = tx.clone();
        let submit_started = std::time::Instant::now();
        let host_for_thread = host.clone();
        // `path` 是从数组里借出来的 `&&'static str`；复制成 `'static` 才能移进线程
        let path: &'static str = path;
        let spawned_ok = std::thread::Builder::new()
            .name(format!("probe-{host}"))
            .spawn(move || {
                // 线程开始、请求开始、请求结束三个点都相对本轮开始记：
                // 只有把"排队"和"真正发请求"分开，才看得出慢在哪一段。
                let thread_ms = round_started.elapsed().as_millis();
                let request_ms = round_started.elapsed().as_millis();
                // 探针 panic 不该拖垮整个探测，当作"没结果"，也保证一定会回消息，
                // 否则主线程要一直等到收尾上界。
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    raw_get(&host_for_thread, 80, path)
                }))
                .unwrap_or(None);
                let _ = tx.send((
                    idx,
                    result,
                    submit_started.elapsed().as_millis(),
                    thread_ms,
                    request_ms,
                    round_started.elapsed().as_millis(),
                ));
            })
            .is_ok();
        if spawned_ok {
            spawned += 1;
        } else {
            crate::trace!("PROBE", "  {} <- 无法创建探测线程", host);
        }
    }
    trace.spawn_ms = spawn_started.elapsed().as_millis();
    // 主线程自己也持有一份发送端，必须丢掉，否则收不满时不会结束
    drop(tx);

    let mut pending = spawned;
    // 上界要覆盖单路的最坏耗时（3 秒连接 + 3 秒读取），否则会在最慢的一路
    // 还没回来时就放弃，白白走到要等 DNS 超时的域名兜底。
    let collect_deadline = std::time::Instant::now() + PROBE_COLLECT_BUDGET;
    while pending > 0 {
        let remaining = collect_deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            crate::trace!("PROBE", "  仍有 {} 路探测未返回，不再等待", pending);
            break;
        }
        let Ok((idx, result, ms, thread_ms, request_ms, done_ms)) = rx.recv_timeout(remaining)
        else {
            break;
        };
        pending -= 1;
        let recv_ms = trace.now_ms();
        if trace.first_ms.is_none() {
            trace.first_ms = Some(recv_ms);
        }
        if let Some(lane) = trace.lanes.get_mut(idx) {
            lane.thread_ms = Some(thread_ms);
            lane.request_ms = Some(request_ms);
            lane.done_ms = Some(done_ms);
            lane.recv_ms = Some(recv_ms);
        }
        let host = ip_probes[idx].0.as_str();
        // 请求耗时只算 raw_get 本身；"线程"仍是从提交前算起，含创建和排队。
        let request_cost = done_ms.saturating_sub(request_ms);
        match &result {
            Some((status, location, body)) => crate::trace!(
                "PROBE",
                "  {} <- HTTP {} Location={:?} body={}字节（请求 {}ms，线程 {}ms，本轮 {}ms 收到）",
                host,
                status,
                location.as_deref().unwrap_or("(无)"),
                body.len(),
                request_cost,
                ms,
                recv_ms
            ),
            None => crate::trace!(
                "PROBE",
                "  {} <- 连接失败（请求 {}ms，线程 {}ms，本轮 {}ms 收到）",
                host,
                request_cost,
                ms,
                recv_ms
            ),
        }
        let Some((status, location, body)) = result else {
            continue;
        };
        if status == 204 {
            return ProbeOutcome::Online;
        }
        if (300..400).contains(&status) {
            if let Some(loc) = location {
                if let Some(outcome) = classify_location(&loc) {
                    return outcome;
                }
                // 不认识的跳转绝不能算"已在线"：普通登录页、故障公告、别的
                // 认证系统都会 302。判成在线就会跳过认证直接退出，用户上不了网
                // 而且日志里只写着"当前已在线"，根本查不出原因。
                // 记下来继续等其它探针；全都不认识时还有阶段 4 的本机自检。
                crate::trace!("PROBE", "  {} <- 无法识别的跳转，继续探测：{}", host, loc);
                last_err = format!("{} 被跳转到未知地址 {}", host, loc);
                continue;
            }
            // 302 但没有 Location：从响应体里捞
            if let Some(found) = extract_portal_url(&body) {
                let found = repair_mac_in_location(&found);
                crate::trace!("PROBE", "  {} <- 从响应体提取到: {}", host, found);
                return ProbeOutcome::Captive(found);
            }
            crate::trace!(
                "PROBE",
                "  {} <- 302 无 Location，响应体 {} 字节也无踪迹",
                host,
                body.len()
            );
        }
    }

    // ---------- 阶段 3：域名兜底 ----------
    // 这里 204 可以判在线：它用的是 gstatic，不在本校白名单里。2026-12-07 注销后
    // 立刻取样，DNS 解析失败、请求 timeout，根本拿不到 204（`tools/net-204-auto.cjs`）。
    // 若哪一天要换域名，必须重跑那个脚本——换成白名单里的域名就会假在线。
    crate::trace!("PROBE", "GET {}（域名兜底）", FALLBACK_PROBE);
    // `redirects(0)` 下，3xx 是**正常响应**（ureq 2 只把 4xx/5xx 归为 Status 错误），
    // 所以 302 必须在 Ok 分支里看 Location；原来只写在 Err 分支，等于永远读不到。
    let mut fallback_redirect: Option<String> = None;
    match agent.get(FALLBACK_PROBE).call() {
        Ok(resp) => {
            let code = resp.status();
            crate::trace!("PROBE", "  <- HTTP {}", code);
            if code == 204 {
                return ProbeOutcome::Online;
            }
            if (300..400).contains(&code) {
                if let Some(loc) = resp.header("location") {
                    crate::trace!("PROBE", "  <- Location: {}", loc);
                    if let Some(outcome) = classify_location(loc) {
                        return outcome;
                    }
                    fallback_redirect = Some(loc.to_string());
                }
            }
        }
        Err(ureq::Error::Status(code, resp)) => {
            crate::trace!("PROBE", "  <- HTTP {}", code);
            if (300..400).contains(&code) {
                if let Some(loc) = resp.header("location") {
                    crate::trace!("PROBE", "  <- Location: {}", loc);
                    if let Some(outcome) = classify_location(loc) {
                        return outcome;
                    }
                    fallback_redirect = Some(loc.to_string());
                }
            }
            if fallback_redirect.is_none() {
                last_err = format!("{} → HTTP {}", FALLBACK_PROBE, code);
            }
        }
        Err(e) => {
            crate::trace!("PROBE", "  <- 失败：{}", e);
            last_err = format!("{} → {}", FALLBACK_PROBE, e);
        }
    }
    if let Some(loc) = fallback_redirect {
        crate::trace!("PROBE", "  <- 域名探针被跳到未知地址：{}", loc);
        if last_err.is_empty() {
            last_err = format!("{} 被跳转到未知地址 {}", FALLBACK_PROBE, loc);
        }
    }

    // ---------- 阶段 4：自己拼（最后的保险） ----------
    //
    // 前提是"门户真的还能连上"。手动断开无线之后，网卡往往还留着旧 IP，
    // 不校验就会把"根本没有网络"误判成"连着但未认证"，接着在死链路上
    // 空跑一整轮登录（实测白等 25 秒），连"去连无线"这一步都不会走到。
    if let Some(ip) = local_ip_for(portal_host).filter(|_| portal_tcp_reachable(portal_host)) {
        let mac = local_mac_for(&ip).unwrap_or_else(|| "00-00-00-00-00-00".to_string());
        let qs = build_query_string(&ip, &mac);
        crate::trace!(
            "PROBE",
            "所有探针都没给出参数，用本机 IP={} 自建 queryString",
            ip
        );
        return ProbeOutcome::Captive(format!(
            "http://{}/eportal/index.jsp?{}",
            portal_host, qs
        ));
    }

    ProbeOutcome::Unknown(if last_err.is_empty() {
        "所有探针均未返回有效结果".to_string()
    } else {
        last_err
    })
}

/// 裸 TCP 发 HTTP 请求，直接解析原始响应头。
///
/// 为什么不用 ureq：实测 ureq 在 `redirects(0)` 下拿到 302 却读不到 `Location`，
/// 而浏览器能正常跳转 —— 说明响应头里确实有，是库把它吃了。
/// 这里自己拼报文，能看到最原始的东西。
fn raw_get(host: &str, port: u16, path: &str) -> Option<(u16, Option<String>, String)> {
    use std::io::{Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};

    // 域名可能同时有 A 和 AAAA：优先 IPv4。校园网没有 IPv6 时，
    // 连 AAAA 会立刻失败，白白丢掉这一路的结论。
    let addrs: Vec<_> = (host, port).to_socket_addrs().ok()?.collect();
    let addr = addrs
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first().copied())?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok()?;
    stream.set_write_timeout(Some(Duration::from_secs(3))).ok()?;

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        path, host, UA
    );
    stream.write_all(req.as_bytes()).ok()?;

    // 收齐响应头即返回；同批读到的 body 仍可用于提取跳转地址。
    const MAX_BYTES: usize = 64 * 1024;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let body_start = loop {
        let remaining = deadline.checked_duration_since(std::time::Instant::now())?;
        if remaining.is_zero() || buf.len() >= MAX_BYTES {
            return None;
        }
        stream.set_read_timeout(Some(remaining)).ok()?;
        let limit = chunk.len().min(MAX_BYTES - buf.len());
        match stream.read(&mut chunk[..limit]) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
    };
    let text = String::from_utf8_lossy(&buf[..body_start]);

    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())?;

    let mut location = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            break; // 头部结束
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("location:") {
            location = Some(line[9..].trim().to_string());
            break;
        }
    }

    let body = String::from_utf8_lossy(&buf[body_start..]).into_owned();
    Some((status, location, body))
}

/// 从 HTML / JS 里找一个带 wlanuserip 的跳转地址
fn extract_portal_url(body: &str) -> Option<String> {
    for marker in ["wlanuserip=", "/eportal/index.jsp?"] {
        if let Some(pos) = body.find(marker) {
            let start = body[..pos].rfind(['"', '\'', '(', '=']).map(|i| i + 1).unwrap_or(0);
            let rest = &body[start..];
            let end = rest
                .find(['"', '\'', ')', ' ', '\n', '\r', '<'])
                .unwrap_or(rest.len());
            let candidate = rest[..end].trim();
            if candidate.len() > 20 && candidate.contains("wlanuserip=") {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

/// 截断日志里的响应片段。
///
/// 必须按字符边界回退：服务端返回的 message 常常是中文，`&s[..n]` 正好切在
/// 三字节字符中间会 panic，而 panic 发生在写日志的路径上，等于把一次登录失败
/// 变成一次"程序没反应"。
fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut end = n;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// 解析门户的在线信息。
///
/// 门户在「刚注销 / 会话已失效」时会返回 200 + 空 body，serde 只会说
/// `EOF while parsing a value at line 1 column 0`——这句话对用户毫无意义，
/// 还会让人以为程序坏了。空响应单独给一句能看懂的话，原始报文留给日志。
fn parse_online_body(raw: &str) -> Result<OnlineInfo> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(EportalError::BadResponse(
            "门户返回了空响应（常见于刚注销或会话已失效，稍后重试即可）".to_string(),
        ));
    }
    serde_json::from_str::<OnlineInfo>(text)
        .map_err(|e| EportalError::BadResponse(format!("{} | {}", e, truncate(text, 200))))
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// 登录入口必须在发任何请求之前拒绝非 ASCII 密码：
    /// 用不可达地址（127.0.0.1:1）做客户端，若校验被挪到网络之后会得到 Unreachable 而不是 Input。
    #[test]
    fn login_rejects_non_ascii_password_before_touching_network() {
        let session = PortalSession {
            query_string: "wlanuserip=10.9.1.2&wlanacname=logic&nasip=10.9.1.2&wlanparameter=00-11-22-33-44-55&userlocation=ethtrunk/1:1".into(),
            user_index: String::new(),
            access_ip: "10.9.1.2".into(),
            access_mac: "00-11-22-33-44-55".into(),
        };
        let client = PortalClient::new("127.0.0.1", 1);
        let err = client
            .login("20250000000", "密码123", Operator::Yd, &session)
            .unwrap_err();
        assert!(matches!(err, EportalError::Input(_)), "应为 Input，实际：{}", err);
    }

    /// drcom_rsa 作为第二道防线：即使绕过 login 直接调用，也拒绝非 ASCII 明文。
    #[test]
    fn drcom_rsa_rejects_non_ascii_plaintext() {
        let m = "c".repeat(256);
        let r = drcom_rsa("密码>1", &m, "10001");
        assert!(matches!(r, Err(EportalError::Input(_))));
    }

    /// 门户文案 → 用户可见提示的映射表：门户改词时这里会先失败，而不是悄悄退回原文。
    #[test]
    fn friendly_maps_known_portal_messages() {
        let cases: &[(&str, &str)] = &[
            ("该账号在线设备已达上限，请下线", "该账号在线设备已达上限。请先在其它设备上注销，或等空闲会话自动过期后再试"),
            ("重复登录", "该账号已在其它设备登录。若确认不是本人操作，请到自助服务强制下线后再试"),
            ("需要验证码", "该账号需要验证码，请点「打开认证页」手动登录一次"),
            ("用户不存在或者密码错误", "账号或密码不正确，请检查后重试"),
            ("认证失败", "认证失败（服务端原文）"),
        ];
        for (raw, want) in cases {
            assert_eq!(&friendly(raw), want, "原文：{}", raw);
        }
        assert_eq!(friendly("  "), "登录失败，服务端没有给出原因");
        assert_eq!(
            friendly("账号已停机"),
            "账号状态异常（账号已停机），请到自助服务处理后再试"
        );
    }

    #[test]
    fn verify_error_classifies_unreachable_as_fatal_only() {
        assert!(verify_error_is_fatal(&EportalError::Unreachable("offline".into())));
        assert!(!verify_error_is_fatal(&EportalError::BadResponse("empty".into())));
        assert!(!verify_error_is_fatal(&EportalError::Rejected("denied".into())));
    }

    #[test]
    fn verify_retries_empty_responses_until_online() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for index in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).unwrap();
                let body = if index < 3 {
                    String::new()
                } else {
                    r#"{"result":"success","userId":"student"}"#.to_string()
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(), body
                )
                .unwrap();
            }
        });
        let client = PortalClient::new("127.0.0.1", port);
        assert!(client
            .wait_until_online("student", None, 4, Duration::ZERO)
            .is_ok());
        server.join().unwrap();
    }

    #[test]
    fn verify_stops_after_six_consecutive_bad_responses() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .unwrap();
            }
        });
        let client = PortalClient::new("127.0.0.1", port);
        // 一直拿不到合法响应属于「状态未知」，不能归到 NotReady：那种情况
        // 账号往往已经在线，注销重登等于把好会话踢掉（2026-12-05 现场）。
        let err = client
            .wait_until_online("student", None, 12, Duration::ZERO)
            .expect_err("一直拿不到合法响应必须失败");
        assert!(
            matches!(err, EportalError::Rejected(_)),
            "应是 Rejected，实际 {err:?}"
        );
        server.join().unwrap();
    }

    #[test]
    fn verify_wait_exhaustion_is_not_ready() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).unwrap();
                // 门户受理了会话，但一直说"用户信息不完整"——这才是可以
                // 注销重登的那一类（2026-12-03 20:59 现场）。
                let body = r#"{"result":"wait","message":"用户信息不完整，请稍后重试"}"#;
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            }
        });
        let client = PortalClient::new("127.0.0.1", port);
        let err = client
            .wait_until_online("student", None, 3, Duration::ZERO)
            .expect_err("wait 一直不到 success 必须失败");
        assert!(
            matches!(err, EportalError::NotReady(_)),
            "应是 NotReady，实际 {err:?}"
        );
        server.join().unwrap();
    }

    const MODULUS: &str = "94dd2a8675fb779e6b9f7103698634cd400f27a154afa67af6166a43fc26417222a79506d34cacc7641946abda1785b7acf9910ad6a0978c91ec84d40b71d2891379af19ffb333e7517e390bd26ac312fe940c340466b4a5d4af1d65c3b5944078f96a1a51a5a53e4bc302818b7c9f63c4a1b07bd7d874cef1c3d4b2f5eb7871";
    const EXPONENT: &str = "10001";

    #[test]
    fn probe_summary_separates_offsets_from_request_cost() {
        // "线程/收到"是本轮偏移，"请求"是这一段本身的耗时，不能混成一个数。
        let trace = ProbeTrace {
            seq: 7,
            started: std::time::Instant::now(),
            ready_ms: 0,
            portal_ms: 12,
            prep_ms: 1,
            spawn_ms: 2,
            first_ms: Some(9),
            lanes: vec![
                LaneTrace {
                    host: "223.5.5.5".to_string(),
                    thread_ms: Some(2),
                    request_ms: Some(3),
                    done_ms: Some(10),
                    recv_ms: Some(12),
                },
                // 线程都没起来时要写明，不能留空让人以为是 0ms
                LaneTrace {
                    host: "1.1.1.1".to_string(),
                    ..LaneTrace::default()
                },
            ],
        };
        let text = trace.summary(&ProbeOutcome::Online, 15);
        assert!(text.contains("探针 #7"), "{text}");
        assert!(text.contains("门户API 12ms"), "{text}");
        assert!(text.contains("请求 7ms"), "应只算请求本身：{text}");
        assert!(text.contains("收到 12ms"), "{text}");
        assert!(text.contains("1.1.1.1 未返回（已提前结束）"), "{text}");
    }

    #[test]
    fn portal_probe_only_connects_ip_literals() {
        // 只有 IP 字面量才生成 TCP 目标；域名维持“可达”，交给上层 HTTP 判断
        let ip = portal_probe_addr("192.0.2.1").expect("IP 字面量应有探测目标");
        assert_eq!(ip.port(), 80);
        assert!(portal_probe_addr("portal.example.edu.cn").is_none());
    }

    #[test]
    #[ignore = "依赖真实网络：校园网透明代理会把任意 80 端口连接判为可达"]
    fn unreachable_portal_blocks_synthesized_query_string() {
        // 手动断开无线后网卡仍留着旧 IP；这种地址必须判为"连不上"，
        // 否则会把"没网"误判成"未认证"，跳过连无线直接去登录。
        assert!(!portal_tcp_reachable("192.0.2.1"), "TEST-NET-1 不该连通");
        // 域名形式不做判断，保持原行为
        assert!(portal_tcp_reachable("portal.example.edu.cn"));
    }

    #[test]
    fn modulus_is_1024_bit() {
        let m = BigUint::parse_bytes(MODULUS.as_bytes(), 16).unwrap();
        assert_eq!(m.bits(), 1024);
        assert_eq!(2 * (m.bits().div_ceil(16) - 1), 126, "块大小应为 126 字节");
    }

    /// 与独立的 Python 验证脚本交叉验证，输出必须逐字节一致。
    /// 期望值由 Python 用同一 modulus / exponent 对 "123456" 加密得出。
    #[test]
    fn rsa_matches_python_reference() {
        let expected = "3635bfa0cf35109876cb56e271d2a9a750b52b5a465665fd84d04eadc4377d0cebe92a69291f6b65543c4f9de6cb4f5a9a9050cea8150613b16319669c1a995470c9dd80ba455d37976958cdefe28466a652473628401151e83e5f849b985505398279d6996e3a2cc846669e0dd6e8d1ac4436f88fa0c62f776a4ba7840f538e";
        let got = drcom_rsa("123456", MODULUS, EXPONENT).unwrap();
        assert_eq!(got.len(), 256);
        assert_eq!(got, expected, "Rust 与 Python 的 RSA 输出不一致");
    }

    #[test]
    fn rsa_single_block() {
        let out = drcom_rsa("123456", MODULUS, EXPONENT).unwrap();
        assert_eq!(out.split(' ').count(), 1);
        assert!(!out.is_empty());
        assert!(out.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn rsa_is_deterministic() {
        let a = drcom_rsa("password", MODULUS, EXPONENT).unwrap();
        let b = drcom_rsa("password", MODULUS, EXPONENT).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn rsa_different_input_different_output() {
        let a = drcom_rsa("aaa", MODULUS, EXPONENT).unwrap();
        let b = drcom_rsa("aab", MODULUS, EXPONENT).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn rsa_long_password_splits() {
        let long = "x".repeat(200);
        let out = drcom_rsa(&long, MODULUS, EXPONENT).unwrap();
        assert_eq!(out.split(' ').count(), 2, "200 字节应分成 2 块（126+74）");
    }

    #[test]
    fn encode_component_matches_js() {
        assert_eq!(encode_component("abc123"), "abc123");
        assert_eq!(encode_component("a=b&c=d"), "a%3Db%26c%3Dd");
        assert_eq!(encode_component("/:@"), "%2F%3A%40");
    }

    #[test]
    fn double_encode_layers() {
        assert_eq!(double_encode("a=b"), "a%253Db");
    }

    #[test]
    fn parse_query_string() {
        let loc = "http://172.16.54.18/eportal/index.jsp?wlanuserip=10.0.0.101&wlanacname=logic&nasip=10.253.0.17&wlanparameter=02-00-00-00-00-01&url=http://x&userlocation=ethtrunk/3:3946.0";
        let s = PortalSession::from_location(loc).unwrap();
        assert_eq!(s.access_ip, "10.0.0.101");
        assert_eq!(s.access_mac, "02-00-00-00-00-01");
        assert!(s.query_string.starts_with("wlanuserip="));
    }

    #[test]
    fn non_ascii_password_is_rejected_before_any_request() {
        let err = validate_password("密码123").unwrap_err();
        assert!(matches!(err, EportalError::Input(_)));
        // 文案要能直接展示给用户，不能带"内部错误："前缀
        assert_eq!(err.to_string(), "密码只能使用半角字符（不能含中文或全角符号）");
        // 全角字符同样不行
        assert!(validate_password("Ａb1").is_err());
        // 常见合法密码不受影响
        assert!(validate_password("Abc123!@#_").is_ok());
        assert!(validate_password("").is_ok());
    }

    #[test]
    fn password_plaintext_is_reversed_with_mac_hint() {
        let qs = "wlanuserip=10.0.0.101&wlanacname=logic&wlanparameter=02-00-00-00-00-01";
        // 没有 mac 参数 → 用 111111111；整体反转
        assert_eq!(password_plaintext("8096019", qs), "111111111>9106908");
        // 有 mac 参数时用它
        assert_eq!(password_plaintext("abc", "wlanuserip=1.2.3.4&mac=XYZ"), "ZYX>cba");
    }

    #[test]
    fn password_cipher_matches_page_js() {
        // 期望值来自认证页自带的 security.js（用 Node 执行同一份代码算出）。
        // 这条测试把「明文格式 + 反转 + 裸 RSA」整条链路钉死，
        // 任何一环被改动都会立刻失败。
        const MODULUS: &str = "94dd2a8675fb779e6b9f7103698634cd400f27a154afa67af6166a43fc26417222a79506d34cacc7641946abda1785b7acf9910ad6a0978c91ec84d40b71d2891379af19ffb333e7517e390bd26ac312fe940c340466b4a5d4af1d65c3b5944078f96a1a51a5a53e4bc302818b7c9f63c4a1b07bd7d874cef1c3d4b2f5eb7871";
        const EXPECTED: &str = "117327a50b0e700622e80952fafce2bcfce5460a002e370f2bed835df44567bc214cf0f4d28d0b623f765136c2541c4347d2270ab16e41e69890e5ef7b3bc92848aa7bbef812e9d5a3b43e8d972fcdcf3dd10278e4f1bedaa34c51bd519798ce0648f2c06cb02261d1f0a9edcf9ac882822ed9e72ee36af7d62021dfdc31a7b2";
        let qs = "wlanuserip=10.0.0.101&wlanacname=logic&nasip=10.253.0.17&wlanparameter=02-00-00-00-00-01";
        let plain = password_plaintext("8096019", qs);
        let enc = drcom_rsa(&plain, MODULUS, "10001").expect("加密失败");
        assert_eq!(enc.len(), 256);
        assert_eq!(enc, EXPECTED);
    }

    #[test]
    fn cookie_replaces_same_name() {
        // 同名 Cookie 只应保留一个，不能无限追加
        let jar = "JSESSIONID=AAA; foo=1";
        let pair = "JSESSIONID=BBB";
        let name = pair.split('=').next().unwrap();
        let prefix = format!("{}=", name);
        let mut parts: Vec<String> = jar
            .split("; ")
            .filter(|p| !p.starts_with(&prefix))
            .map(str::to_string)
            .collect();
        parts.push(pair.to_string());
        let merged = parts.join("; ");
        assert_eq!(merged, "foo=1; JSESSIONID=BBB");
        assert_eq!(merged.matches("JSESSIONID").count(), 1);
    }

    #[test]
    fn mac_validity() {
        // 真实 MAC
        assert!(is_usable_mac("02-00-00-00-00-01"));
        // AC 可能给的占位全零 —— 必须是"不可用"
        assert!(!is_usable_mac("00-00-00-00-00-00"));
        // 格式错误
        assert!(!is_usable_mac(""));
        assert!(!is_usable_mac("02:00:00:00:00:01"));
        assert!(!is_usable_mac("00-11-22-33-44"));
        assert!(!is_usable_mac("zz-72-ee-64-9d-17"));
    }

    #[test]
    fn local_mac_matches_active_adapter() {
        // 本机实测：02-00-00-00-00-01 是 WLAN（在用），
        // 02-00-00-00-00-02 是断开的有线（不能选它）
        if let Some(mac) = local_mac() {
            println!("选中的 MAC = {}", mac);
            assert_ne!(mac, "02-00-00-00-00-02", "不能选断开的网卡");
        }
    }

    #[test]
    fn local_mac_looks_like_mac() {
        // 拿不到就跳过（例如虚拟机/无网卡环境）
        if let Some(mac) = local_mac() {
            println!("本机 MAC = {}", mac);
            assert!(is_usable_mac(&mac), "应返回可用 MAC: {}", mac);
            assert_eq!(mac.len(), 17);
        } else {
            println!("未取到本机 MAC（可接受）");
        }
    }

    #[test]
    fn mac_for_ip_is_scoped_to_that_address() {
        // 不存在的地址不能给出任何网卡的 MAC —— 宁可返回 None 让上层走兜底，
        // 也不能拿另一张网卡的地址去骗服务端
        assert_eq!(mac_for_ip("203.0.113.99"), None);
        assert_eq!(mac_for_ip(""), None);
        assert_eq!(mac_for_ip("not-an-ip"), None);
        assert_eq!(mac_for_ip("0.0.0.0"), None);
    }

    #[test]
    fn mac_for_local_ip_matches_format() {
        if let Some(ip) = local_ip_for(DEFAULT_PORTAL_HOST) {
            println!("本机在门户网段的地址 = {}", ip);
            if let Some(mac) = mac_for_ip(&ip) {
                println!("按 IP 反查到的 MAC = {}", mac);
                assert!(is_usable_mac(&mac), "反查结果格式不合法：{}", mac);
                assert_eq!(mac.len(), 17);
                // getmac 的“首选”网卡未必是按 IP 反查到的这张；不一致只提示，
                // 避免换机器/多网卡环境把格式校验变成环境相关失败。
                if let Some(by_name) = local_mac() {
                    if mac != by_name.to_ascii_lowercase() {
                        println!(
                            "提示：反查 MAC {} 与 getmac 首选 {} 不同（多网卡环境可忽略）",
                            mac, by_name
                        );
                    }
                }
            }
        } else {
            println!("当前不在门户网段，跳过反查校验");
        }
    }

    #[test]
    fn repair_keeps_good_mac() {
        let loc = "http://172.16.54.18/eportal/index.jsp?wlanuserip=10.0.0.101&wlanparameter=02-00-00-00-00-01&url=http://x";
        assert_eq!(repair_mac_in_location(loc), loc, "有效 MAC 不应被改动");
    }

    #[test]
    fn build_query_string_is_clean() {
        let qs = build_query_string("10.0.0.101", "02-00-00-00-00-01");
        // 续行符不能把空格或换行带进来
        assert!(!qs.contains('\n'), "不能有换行");
        assert!(!qs.contains("  "), "不能有连续空格");
        assert!(!qs.contains(' '), "不应该有任何空格");
        assert!(qs.contains("wlanuserip=10.0.0.101"));
        assert!(qs.contains("wlanparameter=02-00-00-00-00-01"));
        assert!(qs.contains("wlanacname=logic"));
        assert!(qs.contains("nasip=10.253.0.17"));

        // 能被自己的解析器读回来
        let loc = format!("http://172.16.54.18/eportal/index.jsp?{}", qs);
        let session = PortalSession::from_location(&loc).expect("应能解析");
        assert_eq!(session.access_ip, "10.0.0.101");
        assert_eq!(session.access_mac, "02-00-00-00-00-01");
    }

    #[test]
    fn raw_get_returns_headers_without_waiting_for_body_or_eof() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).unwrap();
            // 分片发送头部，响应体声明很大且连接保持打开。
            stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://portal/").unwrap();
            stream.write_all(b"eportal/index.jsp?wlanuserip=1.2.3.4\r\nContent-Length: 999999\r\n\r\n").unwrap();
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        let start = std::time::Instant::now();
        let response = raw_get("127.0.0.1", port, "/");
        let elapsed = start.elapsed();
        done_tx.send(()).unwrap();
        server.join().unwrap();
        let (status, location, _) = response.unwrap();
        assert_eq!(status, 302);
        assert_eq!(location.as_deref(), Some("http://portal/eportal/index.jsp?wlanuserip=1.2.3.4"));
        assert!(elapsed < Duration::from_secs(2), "不应等待 body：{elapsed:?}");
    }

    #[test]
    fn raw_get_rejects_incomplete_headers() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).unwrap();
            stream.write_all(b"HTTP/1.1 204 No Content\r\n").unwrap();
        });
        assert!(raw_get("127.0.0.1", port, "/").is_none());
        server.join().unwrap();
    }

    #[test]
    fn raw_get_has_absolute_read_deadline() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(1))).unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).unwrap();
            stream.write_all(b"HTTP/1.1 302 Found\r\nX-Slow: ").unwrap();
            for _ in 0..50 {
                if done_rx.recv_timeout(Duration::from_millis(100)).is_ok() {
                    break;
                }
                if stream.write_all(b"x").is_err() {
                    break;
                }
            }
        });
        let start = std::time::Instant::now();
        let response = raw_get("127.0.0.1", port, "/");
        let elapsed = start.elapsed();
        let _ = done_tx.send(());
        server.join().unwrap();
        assert!(response.is_none());
        assert!(elapsed < Duration::from_millis(4500), "慢读不能续期：{elapsed:?}");
    }

    #[test]
    fn raw_get_works() {
        // 223.5.5.5 是公网 IP，任何认证状态都连得上
        if let Some((status, loc, body)) = raw_get("223.5.5.5", 80, "/") {
            println!("223.5.5.5 -> status={} location={:?} body={}字节", status, loc, body.len());
            assert!((100..600).contains(&status));
        } else {
            println!("223.5.5.5 连接失败（可能当前无外网）");
        }
        // 门户 index.jsp 页
        if let Some((status, loc, body)) = raw_get("172.16.54.18", 80, "/eportal/index.jsp") {
            println!("portal/index.jsp -> status={} location={:?} body={}字节", status, loc, body.len());
        }
    }

    #[test]
    fn local_ip_is_reachable() {
        // 只验证能拿到一个像样的 IPv4，不假设具体网段
        if let Some(ip) = local_ip_for("172.16.54.18") {
            assert!(ip.split('.').count() == 4, "应是 IPv4: {}", ip);
            assert!(!ip.starts_with("127."));
        }
    }

    #[test]
    fn operator_roundtrip() {
        for op in [Operator::Dx, Operator::Yd, Operator::Lt, Operator::Campus] {
            assert_eq!(Operator::from_code(op.code()), Some(op));
        }
        assert_eq!(Operator::Yd.label(), "移动");
    }

    #[test]
    fn parse_online_info() {
        let raw = r#"{"result":"success","userId":"20250000000","userIp":"10.0.0.101","service":"移动","keepaliveInterval":0}"#;
        let info: OnlineInfo = serde_json::from_str(raw).unwrap();
        assert!(info.is_online());
        assert_eq!(info.user_id.as_deref(), Some("20250000000"));
        assert_eq!(info.keepalive_interval, Some(0));
    }

    #[test]
    fn parse_page_info() {
        let raw = r#"{"passwordEncrypt":"true","publicKeyExponent":"10001","publicKeyModulus":"abc","validCodeUrl":""}"#;
        let info: PageInfo = serde_json::from_str(raw).unwrap();
        assert!(info.needs_encrypt());
        assert_eq!(info.public_key_modulus.as_deref(), Some("abc"));
    }

    #[test]
    fn missing_encrypt_flag_never_downgrades_to_plaintext() {
        // 认证页走 HTTP，可被中间人改写。若把"字段缺失"当成"不用加密"，
        // 攻击者只要让 pageInfo 返回 `{}` 就能收到明文密码。
        assert!(
            PageInfo::default().needs_encrypt(),
            "字段缺失时必须按需要加密处理"
        );
        let off = PageInfo {
            password_encrypt: Some("false".into()),
            ..Default::default()
        };
        assert!(!off.needs_encrypt(), "只有服务端明确写 false 才允许明文");
        let on = PageInfo {
            password_encrypt: Some("TRUE".into()),
            ..Default::default()
        };
        assert!(on.needs_encrypt());
    }

    #[test]
    fn unknown_redirect_is_not_treated_as_online() {
        // 普通登录页、故障公告、别的认证系统都会 302；判成"已在线"就会跳过认证。
        assert!(classify_location("http://202.114.177.246/login").is_none());
        assert!(classify_location("http://example.com/notice.html").is_none());
        assert!(matches!(
            classify_location("http://202.114.177.246/eportal/index.jsp?wlanuserip=1.2.3.4"),
            Some(ProbeOutcome::Captive(_))
        ));
        assert!(matches!(
            classify_location("http://202.114.177.246/eportal/success.jsp"),
            Some(ProbeOutcome::Online)
        ));
        assert!(matches!(
            classify_location("http://202.114.177.246/eportal/other.jsp"),
            Some(ProbeOutcome::Captive(_))
        ));
    }

    #[test]
    fn empty_portal_body_is_reported_in_plain_words() {
        // 门户刚注销时会回 200 + 空 body；把 serde 原文抛给用户等于没说
        let err = parse_online_body("  \r\n").unwrap_err();
        let text = err.to_string();
        assert!(text.contains("空响应"), "{text}");
        assert!(!text.contains("EOF"), "不该把 serde 原文抛给用户：{text}");
    }

    #[test]
    fn portal_body_still_parses_normally() {
        let info = parse_online_body(r#"{"result":"fail","message":"用户可能已经下线"}"#).unwrap();
        assert!(!info.is_online());
        assert_eq!(info.message.as_deref(), Some("用户可能已经下线"));
    }

    #[test]
    fn nas_cache_rebuilds_the_same_query_string() {
        // 2026-11-20 16:28 冷启动的真实 queryString；用同一份 IP 重拼必须逐字节
        // 相同，否则 `double_encode` 之后服务端看到的就是另一串参数。
        let qs = "wlanuserip=10.9.1.2&wlanacname=logic&nasip=10.253.0.17\
                  &wlanparameter=02-00-00-00-00-01\
                  &url=http://223.5.5.5/&userlocation=ethtrunk/3:3946.0";
        let cache = NasCache::from_query_string(qs).expect("真实参数应能解析");
        assert_eq!(cache.wlanacname, "logic");
        assert_eq!(cache.nasip, "10.253.0.17");
        assert_eq!(cache.query_string("10.9.1.2"), qs);

        // 换个 IP 只改 wlanuserip，其余原样
        let other = cache.query_string("10.9.1.2");
        assert!(other.starts_with("wlanuserip=10.9.1.2&"));
        assert!(other.contains("&nasip=10.253.0.17&"));
    }

    #[test]
    fn nas_cache_refuses_useless_parameters() {
        // AC 偶尔把 wlanparameter 填成全零；缓存它等于缓存一次必然失败
        let zero = "wlanuserip=1.2.3.4&wlanacname=logic&nasip=10.253.0.17\
                    &wlanparameter=00-00-00-00-00-00&userlocation=ethtrunk/3:1.0";
        assert!(NasCache::from_query_string(zero).is_none());

        // 缺 userlocation 也不缓存：拼出来的串和 AC 下发的不一致
        let partial = "wlanuserip=1.2.3.4&wlanacname=logic\
                       &nasip=10.253.0.17&wlanparameter=02-00-00-00-00-01";
        assert!(NasCache::from_query_string(partial).is_none());

        // 空串、乱串都不能 panic
        assert!(NasCache::from_query_string("").is_none());
        assert!(NasCache::from_query_string("not a query string").is_none());
    }

    #[test]
    fn truncate_never_splits_multibyte_chars() {
        // 服务端 message 常是中文；按字节硬切会 panic 在写日志的路径上
        let s = "认证失败：账号或密码不正确abc";
        for n in 0..=s.len() {
            let got = truncate(s, n);
            assert!(got.ends_with('…') || got == s, "n={n} 结果异常：{got:?}");
        }
        assert_eq!(truncate("abc", 10), "abc");
        assert_eq!(truncate("", 0), "");
    }
}
