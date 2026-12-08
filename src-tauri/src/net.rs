//! 出网细节：解析时优先 IPv4。
//!
//! 校园网会给终端下发 IPv6 地址，但出口常常不通。Windows 的 `getaddrinfo` 按
//! RFC 6724 把 AAAA 排在前面，于是连接先撞上一条**黑洞**路由，一直等到超时
//! （实测 `os error 10060`，1.4 秒白等），而同一时刻 `curl` 走 IPv4 是通的。
//!
//! 这不是统计接口独有的问题：2026-12-03 14:31 的更新检查失败也是同一个原因。
//! 所以解析顺序在这里统一处理，更新、统计、下载共用。

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

/// IPv4 优先的解析器：A 记录排前面，AAAA 留作兜底。
pub struct Ipv4First;

impl ureq::Resolver for Ipv4First {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for addr in netloc.to_socket_addrs()? {
            if addr.is_ipv4() {
                v4.push(addr);
            } else {
                v6.push(addr);
            }
        }
        if v4.is_empty() {
            return Ok(v6);
        }
        v4.extend(v6);
        Ok(v4)
    }
}

/// 统一的 HTTPS agent：只走 HTTPS、带超时、走环境变量代理、IPv4 优先。
pub fn agent(timeout: Duration, connect: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        // 同时拒绝初始 HTTP 请求和重定向降级到 HTTP
        .https_only(true)
        .timeout(timeout)
        .timeout_connect(connect)
        .resolver(Ipv4First)
        .try_proxy_from_env(true)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ureq::Resolver;

    #[test]
    fn resolver_prefers_ipv4_and_keeps_ipv6() {
        let list = Ipv4First.resolve("localhost:80").unwrap();
        assert!(!list.is_empty());
        let first_v6 = list.iter().position(|a| a.is_ipv6());
        let last_v4 = list.iter().rposition(|a| a.is_ipv4());
        if let (Some(v6), Some(v4)) = (first_v6, last_v4) {
            assert!(v4 < v6, "IPv4 必须排在 IPv6 前面");
        }
    }

    /// 真实网络用例：IPv6 出口不通的环境里，默认解析顺序会白等到超时
    /// （`os error 10060`），IPv4 优先应当能直接连上。需要校园网/公网，CI 跳过。
    ///
    /// 这里固定打 pages.dev 而不是默认源：自建域名太新，本机 DNS 的负缓存
    /// 还没过期时也会解析失败，那属于环境问题，不该混进解析器的回归用例。
    /// 换域名后的整条路径由 `live_update_path_survives_a_dead_primary_source` 覆盖。
    #[test]
    #[ignore = "依赖真实网络"]
    fn https_works_with_ipv4_first() {
        let agent = agent(Duration::from_secs(10), Duration::from_secs(8));
        let resp = agent.get(crate::config::LEGACY_UPDATE_URL).call();
        assert!(
            resp.is_ok(),
            "IPv4 优先的 agent 应能连上更新站：{:?}",
            resp.err()
        );
    }
}
