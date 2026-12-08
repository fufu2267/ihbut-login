//! 匿名使用统计（旁路，永不阻塞登录）
//!
//! 只在一次运行**结束之后**发一次，内容仅 5 个字段：
//!
//! | 字段 | 含义 |
//! |------|------|
//! | `id` | 本机随机标识（UUIDv4），与硬件无关，删配置即换新 |
//! | `v`  | 程序版本 |
//! | `r`  | `ok` / `online` / `fail` |
//! | `d`  | 耗时档位 0~4（<5s / 5-15s / 15-30s / 30-60s / >60s） |
//! | `os` | Windows 内核 build 号 |
//!
//! **不上报**学号、密码、SSID、MAC、主机名、日志内容。上报失败只写一行日志，
//! 绝不重试、绝不抛错、绝不拖慢登录。
//!
//! 统计是常开的：它的用途只有一个——判断某次更新有没有把登录改坏，
//! 样本缺一块（比如默认关闭）就看不出到底是"没人用"还是"都坏了"。
//! 代价是必须把字段清单公开写在 README 里，让愿意查的人能查到。

use crate::config;
use crate::logx;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 上报地址跟着更新源一起换到自建域名：pages.dev 在国内经常连不上，
/// 统计虽然只是旁路，但一条都收不到就失去了「发现更新把登录改坏」的作用。
/// 两个域名是同一个 Pages 项目，旧客户端继续走 pages.dev 也照收。
const ENDPOINT: &str = "https://ihbut.hzhloverx.kdns.fr/api/report";
/// 同一台机器两次上报的最小间隔。防止无线事件密集触发时把次数刷高。
const MIN_GAP_SECS: u64 = 600;

/// 一次运行的结果。
#[derive(Debug, Clone, Copy)]
pub enum Outcome {
    /// 提交认证并登录成功
    Ok,
    /// 本来就在线，没提交认证
    Online,
    /// 任何一种失败
    Fail,
}

impl Outcome {
    fn code(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Online => "online",
            Outcome::Fail => "fail",
        }
    }
}

/// 耗时归档成 5 档，故意做粗：精确耗时组合起来会变成指纹。
fn bucket(ms: u128) -> u8 {
    match ms {
        m if m < 5_000 => 0,
        m if m < 15_000 => 1,
        m if m < 30_000 => 2,
        m if m < 60_000 => 3,
        _ => 4,
    }
}

/// 上报一次，最多阻塞 `budget`。
///
/// 同步而不是丢进线程：`--auto` 结束后进程立刻 `exit`，后台线程会被直接掐断，
/// 请求根本发不出去（1.0.2 首次真机验证就是这么丢的）。这里用硬超时兜住，
/// 最坏情况也就多等一秒多，比"统计永远为零"强。
pub fn send(outcome: Outcome, duration_ms: u128, budget: Duration) {
    let started = std::time::Instant::now();
    if let Err(failed) = report(outcome, duration_ms, budget) {
        let ms = started.elapsed().as_millis();
        // 措辞按阶段分开：连接阶段失败是"确实没发出去"，请求发出后没等到响应
        // 则很可能已经写进库了（2026-12-03 21:22：日志写"未完成"，D1 里
        // reports 已 +1）。混成一句会让人误判统计丢了。
        let text = if failed.sent {
            format!(
                "统计已发出，未收到回执（{}ms，服务端可能已记录）：{}",
                ms, failed.detail
            )
        } else {
            format!("统计未发出（{}ms）：{}", ms, failed.detail)
        };
        logx::write("STATS", &text);
    }
}

/// 上报失败的结果。
///
/// `sent` 表示请求是否已经发到服务端——只影响日志措辞，不影响任何判断。
struct Failed {
    sent: bool,
    detail: String,
}

impl Failed {
    /// 本地就没走通（读配置失败、生成 UUID 失败）：肯定没发出去。
    fn local(detail: String) -> Self {
        Self {
            sent: false,
            detail,
        }
    }
}

/// 只有"根本没连上"才算没发出去，其余阶段一律按"可能已送达"记。
///
/// ureq 的 `Io` 既可能是写失败也可能是读失败，分不清就选不会误导的那一侧：
/// 说"可能已记录"顶多是句废话，说"没发出去"却可能与事实相反。
fn reached_server(kind: ureq::ErrorKind) -> bool {
    use ureq::ErrorKind;
    !matches!(
        kind,
        ErrorKind::Dns
            | ErrorKind::ConnectionFailed
            | ErrorKind::InsecureRequestHttpsOnly
            | ErrorKind::ProxyConnect
            | ErrorKind::ProxyUnauthorized
            | ErrorKind::InvalidProxyUrl
            | ErrorKind::InvalidUrl
            | ErrorKind::UnknownScheme
    )
}

/// 本轮是「本来就在线」而不是「提交认证成功」。
static ONLINE: AtomicBool = AtomicBool::new(false);

pub fn mark_online() {
    ONLINE.store(true, Ordering::Relaxed);
}

/// 取走本次进程内是否出现过「已在线」。
pub fn take_online() -> bool {
    ONLINE.swap(false, Ordering::Relaxed)
}

fn report(outcome: Outcome, duration_ms: u128, budget: Duration) -> Result<(), Failed> {
    let cfg = config::try_load_config().map_err(Failed::local)?;

    // 10 分钟内不重复上报：开机、无线事件可能在一个早上触发好几次
    let now = unix_now();
    let stamp = config::local_dir().ok().map(|d| d.join("stats-at"));
    if let Some(path) = &stamp {
        if let Ok(text) = std::fs::read_to_string(path) {
            let last = text.trim().parse::<u64>().unwrap_or(0);
            if !due(last, now) {
                return Ok(());
            }
        }
    }

    // 打点放在发送**之前**：原来只在成功后写，网络一断就永远不落盘，
    // 于是每个无线事件拉起的进程都重试一次——2026-12-03 20:36 的日志里
    // 4 秒内连发三次，每次白等 1.2~2.4 秒，日志也被刷了三行。
    // 统计是旁路，一次没送到远不如"断网时反复重试"更值得避免；
    // 真有连续失败，下一个 10 分钟窗口自然会再试。
    if let Some(path) = &stamp {
        let _ = std::fs::write(path, now.to_string());
    }

    let id = if cfg.install_id.is_empty() {
        let fresh = new_uuid().map_err(Failed::local)?;
        let saved = fresh.clone();
        let _ = config::update(move |c| {
            if c.install_id.is_empty() {
                c.install_id = saved;
            }
        });
        fresh
    } else {
        cfg.install_id
    };

    let body = serde_json::json!({
        "id": id,
        "v": crate::VERSION,
        "r": outcome.code(),
        "d": bucket(duration_ms),
        "os": os_build(),
    })
    .to_string();

    // 连接和读取共用一个预算。注意它**不是**总时限：ureq 的 timeout 是每次
    // 读写操作的上限，DNS 解析不在其中，所以最坏情况会是"解析 + 连接超时"相加。
    // 必须 IPv4 优先，否则会先撞上不通的 IPv6 出口白等到超时。
    let agent = crate::net::agent(budget, budget);
    agent
        .post(ENDPOINT)
        .set("content-type", "application/json")
        .send_string(&body)
        .map_err(|e| Failed {
            sent: reached_server(e.kind()),
            detail: e.to_string(),
        })?;

    Ok(())
}

/// 距上次打点是否已过节流窗口。
///
/// 抽成纯函数只为能测边界：打点写的是 `%LOCALAPPDATA%` 下的真实文件，
/// 测试不该去碰用户目录。`last == 0` 表示从没报过。
fn due(last: u64, now: u64) -> bool {
    last == 0 || now.saturating_sub(last) >= MIN_GAP_SECS
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// UUIDv4：16 字节系统随机数，与硬件无关。
fn new_uuid() -> Result<String, String> {
    use ring::rand::SecureRandom;
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes)
        .map_err(|_| "取不到随机数".to_string())?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 10xx
    let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        hex[0..4].join(""),
        hex[4..6].join(""),
        hex[6..8].join(""),
        hex[8..10].join(""),
        hex[10..16].join("")
    ))
}

/// Windows 内核 build 号，用于区分 Win10 / Win11。读不到就留空。
fn os_build() -> String {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", KEY_READ)
        .and_then(|key| key.get_value::<String, _>("CurrentBuildNumber"))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_buckets_are_coarse() {
        assert_eq!(bucket(0), 0);
        assert_eq!(bucket(4_999), 0);
        assert_eq!(bucket(5_000), 1);
        assert_eq!(bucket(14_999), 1);
        assert_eq!(bucket(15_000), 2);
        assert_eq!(bucket(30_000), 3);
        assert_eq!(bucket(60_000), 4);
    }

    #[test]
    fn throttle_window_boundaries() {
        // 从没上报过（last = 0）永远允许
        assert!(due(0, 1_000));
        // 窗口内跳过
        assert!(!due(1_000, 1_005));
        assert!(!due(1_000, 1_599));
        // 正好到点就放行，避免边界上少算一次
        assert!(due(1_000, 1_600));
        // 系统时间被往回调时保守跳过，不能因为时钟乱跳就狂发
        assert!(!due(2_000, 1_500));
    }

    #[test]
    fn only_pre_send_failures_count_as_not_sent() {
        use ureq::ErrorKind;
        // 连都连不上：肯定没发出去
        assert!(!reached_server(ErrorKind::Dns));
        assert!(!reached_server(ErrorKind::ConnectionFailed));
        // 请求已经上路，后面出什么事都只能算"可能已送达"
        assert!(reached_server(ErrorKind::Io));
        assert!(reached_server(ErrorKind::BadStatus));
        assert!(reached_server(ErrorKind::HTTP));
        assert!(reached_server(ErrorKind::TooManyRedirects));
    }

    #[test]
    fn uuid_has_v4_shape() {
        let a = new_uuid().unwrap();
        let b = new_uuid().unwrap();
        assert_ne!(a, b, "两次生成必须不同");
        assert_eq!(a.len(), 36);
        let parts: Vec<&str> = a.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12]
        );
        assert!(parts[2].starts_with('4'), "版本位必须是 4");
        assert!(
            matches!(parts[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b'),
            "variant 位必须是 8/9/a/b"
        );
    }
}
