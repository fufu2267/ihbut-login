//! M1 独立观测器。
//!
//! 只回答一个问题：这台机器**从什么时候开始真的能上网**。
//! 不参与认证、不读凭据、不改任何配置，跑满指定秒数自行退出。
//!
//! 时间基与主程序一致（`GetTickCount64`，开机毫秒计数），因此 CSV 里的
//! `t_ms` 可以直接和 app.log 里的「开机后 X s」对齐，不需要再做时区换算。
//!
//! 用法：`m1probe.exe [持续秒数]`，默认 180 秒。

// release 版不弹控制台：它会在登录时被启动，闪一下黑框会让人以为中毒
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount64() -> u64;
    fn GetLocalTime(st: *mut LocalTime);
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct LocalTime {
    year: u16,
    month: u16,
    dow: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    millis: u16,
}

fn uptime_ms() -> u64 {
    unsafe { GetTickCount64() }
}

fn wall() -> String {
    // 现在是开机后第 offset_ms 毫秒；直接问系统的本地时间，避免自己做时区运算。
    let mut st = LocalTime::default();
    unsafe { GetLocalTime(&mut st) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        st.year, st.month, st.day, st.hour, st.minute, st.second, st.millis
    )
}

/// 两个目标分工不同，**只有第一个能判「真通」**：
/// - `223.5.5.5`：IP 直连、不走 DNS。在线时它回 404（真实服务器的响应），
///   被劫持时回 302 到认证页——这一对组合是可靠的判据；
/// - `connect.rom.miui.com`：只作参照。2026-11-20 11:39 实测，**认证前它也回 204**
///   （本校把这类探测域名白名单放行了），所以它的 204 不能当「已在线」。
const TARGETS: [(&str, &str, &str, bool); 2] = [
    ("223.5.5.5", "223.5.5.5", "/", true),
    (
        "connect.rom.miui.com",
        "connect.rom.miui.com",
        "/generate_204",
        false,
    ),
];

struct Row {
    class: &'static str,
    code: u16,
    location: String,
    connect_ms: u128,
    total_ms: u128,
    detail: String,
}

fn probe_one(host: &str, host_header: &str, path: &str, authority: bool) -> Row {
    let started = Instant::now();
    let addr: SocketAddr = match (host, 80u16).to_socket_addrs() {
        Ok(mut it) => match it.find(|a| a.is_ipv4()).or_else(|| it.next()) {
            Some(a) => a,
            None => {
                return Row {
                    class: "dns_empty",
                    code: 0,
                    location: String::new(),
                    connect_ms: started.elapsed().as_millis(),
                    total_ms: started.elapsed().as_millis(),
                    detail: String::new(),
                }
            }
        },
        Err(e) => {
            return Row {
                class: "dns_fail",
                code: 0,
                location: String::new(),
                connect_ms: started.elapsed().as_millis(),
                total_ms: started.elapsed().as_millis(),
                detail: e.to_string().replace(',', ";"),
            }
        }
    };

    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_millis(800)) {
        Ok(s) => s,
        Err(e) => {
            return Row {
                class: "no_route",
                code: 0,
                location: String::new(),
                connect_ms: started.elapsed().as_millis(),
                total_ms: started.elapsed().as_millis(),
                detail: e.to_string().replace(',', ";"),
            }
        }
    };
    let connect_ms = started.elapsed().as_millis();
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));

    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {host_header}\r\nUser-Agent: m1probe/0.1\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = stream.write_all(request.as_bytes()) {
        return Row {
            class: "io",
            code: 0,
            location: String::new(),
            connect_ms,
            total_ms: started.elapsed().as_millis(),
            detail: e.to_string().replace(',', ";"),
        };
    }

    let mut buf = [0u8; 1400];
    let n = match stream.read(&mut buf) {
        Ok(n) => n,
        Err(e) => {
            return Row {
                class: "no_reply",
                code: 0,
                location: String::new(),
                connect_ms,
                total_ms: started.elapsed().as_millis(),
                detail: e.to_string().replace(',', ";"),
            }
        }
    };

    let text = String::from_utf8_lossy(&buf[..n]);
    let mut lines = text.lines();
    let status = lines.next().unwrap_or("");
    let code = status
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let location = text
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("location:"))
        .and_then(|l| l.get(9..))
        .unwrap_or("")
        .trim()
        .replace(',', ";");

    // 判定顺序很重要：先认认证页（被劫持），再认在线，最后才看其它跳转。
    // 权威目标回 4xx 说明请求真的到达了目标主机（被劫持的链路一定先 302 到认证页）。
    let class = if location.contains("eportal") || location.contains("wlanuserip") {
        "captive"
    } else if authority && (400..500).contains(&code) {
        "online"
    } else if code == 204 {
        // 非权威目标：白名单域名在认证前也回 204，不能当依据
        if authority {
            "online"
        } else {
            "walled204"
        }
    } else if (300..400).contains(&code) {
        "redirect"
    } else if code == 200 {
        "http200"
    } else {
        "other"
    };

    Row {
        class,
        code,
        location,
        connect_ms,
        total_ms: started.elapsed().as_millis(),
        detail: String::new(),
    }
}

fn main() {
    let seconds: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(180);

    let dir = std::env::var("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("iHBUT-Login");
    let _ = fs::create_dir_all(&dir);

    // 文件名只用来区分批次，不含任何机器标识
    let stamp = {
        let mut st = LocalTime::default();
        unsafe { GetLocalTime(&mut st) };
        format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}",
            st.year, st.month, st.day, st.hour, st.minute, st.second
        )
    };
    let path = dir.join(format!("m1-probe-{stamp}.csv"));

    let mut out = match File::create(&path) {
        Ok(f) => f,
        Err(_) => return,
    };

    let _ = writeln!(out, "# t_ms 是开机毫秒计数，与 app.log 同源");
    let _ = writeln!(
        out,
        "# class: online=真通(权威目标回4xx/204) captive=认证页 redirect=其它跳转 http200=被投毒页面 walled204=白名单放行的204(不可信) no_route=无路由 dns_fail=域名解析失败"
    );
    let _ = writeln!(out, "t_ms,wall,target,code,class,location,connect_ms,total_ms,detail");

    let t0 = uptime_ms();
    let _ = writeln!(
        out,
        "{t0},{},start,-,start,-,-,-,-",
        wall()
    );
    let _ = out.flush();

    let started = Instant::now();
    let deadline = started + Duration::from_secs(seconds);
    let mut first_captive: Option<u64> = None;
    let mut first_online: Option<u64> = None;
    let mut first_reply: Option<u64> = None;
    let mut requests: u64 = 0;

    while Instant::now() < deadline {
        // t_ms 与 wall 必须在同一刻取，否则一次 800ms 的连接超时会让两者对不上
        let t = uptime_ms();
        let w = wall();
        for (host, host_header, req_path, trusted) in TARGETS.iter() {
            let row = probe_one(host, host_header, req_path, *trusted);
            requests += 1;
            if row.class != "no_route" && row.class != "dns_fail" && row.class != "no_reply" {
                first_reply.get_or_insert(t);
            }
            if row.class == "captive" {
                first_captive.get_or_insert(t);
            }
            if row.class == "online" {
                first_online.get_or_insert(t);
            }
            let _ = writeln!(
                out,
                "{t},{w},{host},{},{},{},{},{},{}",
                row.code,
                row.class,
                if row.location.is_empty() { "-" } else { row.location.as_str() },
                row.connect_ms,
                row.total_ms,
                if row.detail.is_empty() { "-" } else { row.detail.as_str() },
            );
        }
        let _ = out.flush();

        // 前 30 秒是关键时刻，500ms 一采；之后降频，减少对门户的压力
        let step = if started.elapsed() < Duration::from_secs(30) {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(1500)
        };
        std::thread::sleep(step);
    }

    // 汇总按「探测开始后」的相对时间报，绝对 uptime 只留在 CSV 里做对齐
    let fmt = |v: Option<u64>| match v {
        Some(ms) => format!("+{:.2}s", ms.saturating_sub(t0) as f64 / 1000.0),
        None => "未出现".to_string(),
    };
    let _ = writeln!(
        out,
        "# summary first_reply={} first_captive={} first_online={} requests={requests}",
        fmt(first_reply),
        fmt(first_captive),
        fmt(first_online)
    );
    let _ = out.flush();
}
