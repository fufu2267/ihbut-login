//! 更新包的下载与校验（原在 lib.rs，按域拆出）。
//!
//! 只含纯 IO 与校验：清单字段校验、镜像候选排序、分块下载、大小/魔数/SHA-256 三件套。
//! 不碰界面与状态机，便于单测直接覆盖。

use super::{
    config, hex, logx, safe_version, update_agent, update_dir, UpdateInfo, MAX_INSTALLER_BYTES,
    MIN_INSTALLER_BYTES, UPDATE_DOWNLOAD_SEQ, UPDATE_STAGE,
};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

/// 更新链的错误类型。
///
/// 之前是拼好的中文 `String`，调用方靠 `contains("校验失败")` 判断"要不要换下一个镜像"；
/// 改文案就会改行为。现在由类型决定，文案只负责展示。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UpdateErr {
    /// 清单字段不合法（地址非 HTTPS、sha256 缺失等）
    InvalidManifest(String),
    /// 下载完了但摘要对不上：内容本身不对
    HashMismatch { want: String, got: String },
    /// 文件头不是 PE/MSI：多半是网关换页或错误页
    BadMagic,
    /// 体积超过上限或下载不完整
    TooLarge(String),
    /// 传输层失败（连接、读取中断）
    Transport(String),
    /// 本地读写失败（落盘、回读、改名）
    Io(String),
}

impl std::fmt::Display for UpdateErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpdateErr::InvalidManifest(s) | UpdateErr::TooLarge(s) => write!(f, "{}", s),
            UpdateErr::HashMismatch { want, got } => {
                write!(f, "安装包校验失败（期望 {}，实际 {}）", want, got)
            }
            UpdateErr::BadMagic => write!(f, "下载到的不是安装包（可能是错误页）"),
            UpdateErr::Transport(s) | UpdateErr::Io(s) => write!(f, "{}", s),
        }
    }
}

// 调用方（check_update / install_update 等）仍返回 Result<_, String>：保持界面文案不变。
impl From<UpdateErr> for String {
    fn from(e: UpdateErr) -> String {
        e.to_string()
    }
}

/// 一个地址失败后是否值得再试下一个镜像。
///
/// 校验失败 / 不是安装包说明内容本身不对，换地址也没意义；其余才继续换源。
pub(crate) fn mirror_worth_trying_next(err: &UpdateErr) -> bool {
    !matches!(err, UpdateErr::HashMismatch { .. } | UpdateErr::BadMagic)
}

pub(crate) fn validate_update_info(info: &UpdateInfo) -> Result<&str, UpdateErr> {
    if !info.url.trim().starts_with("https://") {
        return Err(UpdateErr::InvalidManifest("更新包地址必须使用 HTTPS".into()));
    }
    if let Some(bad) = info
        .mirrors
        .iter()
        .find(|u| !u.trim().is_empty() && !u.trim().starts_with("https://"))
    {
        return Err(UpdateErr::InvalidManifest(format!("备用下载地址必须使用 HTTPS：{}", bad.trim())));
    }
    let digest = info.sha256.as_deref().unwrap_or("").trim();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdateErr::InvalidManifest("更新清单必须提供有效的 64 位十六进制 SHA256".into()));
    }
    Ok(digest)
}

/// 把 pages.dev 上的安装包地址改写到自建域名。
///
/// 清单本体已经从自建域名取了，但 `url` 字段里写的还是 pages.dev——而那个域名
/// 正是国内最常连不上的地方，最坏情况是「能查到有新版、就是下不动」。两个域名
/// 指向同一个 Pages 项目，同一个文件，SHA-256 校验不受影响；原地址仍留在候选
/// 列表里，改写的这一条只是排到前面。
pub(crate) fn prefer_update_host(url: &str) -> Option<String> {
    // 旧域名从配置常量推导，换域名时只改 config.rs 一处
    let legacy_origin = config::LEGACY_UPDATE_URL.strip_suffix("/version.json")?;
    let rest = url.strip_prefix(legacy_origin)?;
    if !rest.starts_with('/') || rest.len() < 2 {
        return None;
    }
    let origin = config::UPDATE_URL.strip_suffix("/version.json")?;
    Some(format!("{}{}", origin, rest))
}

/// 安装包的全部候选地址：主地址在前，备用镜像按清单顺序，去重且忽略空串。
pub(crate) fn installer_urls(info: &UpdateInfo) -> Vec<String> {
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
pub(crate) fn download_installer(
    info: &UpdateInfo,
    mut progress: impl FnMut(u64, u64),
) -> Result<PathBuf, UpdateErr> {
    let want = validate_update_info(info)?.to_string();
    // 安装包后缀跟随清单里的 URL：MSI 版下载成 .msi，msiexec 才肯认。
    let ext = if info.url.trim().to_ascii_lowercase().ends_with(".msi") {
        "msi"
    } else {
        "exe"
    };
    let dest = update_dir()
        .map_err(UpdateErr::Io)?
        .join(format!("ihbut-login-{}.{}", safe_version(&info.version), ext));
    let urls = installer_urls(info);
    run_mirror_attempts(&urls, |url, _i| download_one(url, &dest, &want, &mut progress))?;
    Ok(dest)
}

/// 按顺序尝试候选地址，直到成功或遇到"内容本身不对"的错误。
///
/// 抽成高阶函数是为了让换源策略可测：校验失败 / 不是安装包说明内容不对，换地址无意义；
/// 其余错误（传输、写入、体积）继续试下一个镜像。日志在失败后、准备换源时才写。
pub(crate) fn run_mirror_attempts<F>(urls: &[String], mut attempt: F) -> Result<(), UpdateErr>
where
    F: FnMut(&str, usize) -> Result<(), UpdateErr>,
{
    let mut last_err: Option<UpdateErr> = None;
    for (i, url) in urls.iter().enumerate() {
        match attempt(url, i) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let stop = !mirror_worth_trying_next(&e);
                last_err = Some(e);
                if stop {
                    break;
                }
                if i + 1 < urls.len() {
                    logx::write(
                        "UPDATE",
                        &format!("主地址失败，改用备用地址：{}", urls[i + 1]),
                    );
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| UpdateErr::Transport("没有可用的下载地址".into())))
}

pub(crate) fn download_one(
    url: &str,
    dest: &Path,
    want: &str,
    progress: &mut impl FnMut(u64, u64),
) -> Result<(), UpdateErr> {
    // 每次下载使用独立文件，避免并发入口互相截断或清理对方的临时文件。
    let tmp = dest.with_file_name(format!(
        "{}.{}.{}.part",
        dest.file_stem().and_then(|s| s.to_str()).unwrap_or("installer"),
        std::process::id(),
        UPDATE_DOWNLOAD_SEQ.fetch_add(1, Ordering::Relaxed)
    ));

    let resp = match update_agent(Duration::from_secs(300)).get(url).call() {
        Ok(resp) => resp,
        Err(e) => return Err(UpdateErr::Transport(format!("下载失败：{}", e))),
    };
    let total = resp
        .header("content-length")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    if total > MAX_INSTALLER_BYTES {
        return Err(UpdateErr::TooLarge("安装包体积异常，已中止".into()));
    }

    let mut reader = resp.into_reader();
    let mut file = std::fs::File::create(&tmp)
        .map_err(|e| UpdateErr::Io(format!("写入安装包失败：{}", e)))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut done: u64 = 0;
    loop {
        let n = match std::io::Read::read(&mut reader, &mut buf) {
            Ok(n) => n,
            Err(e) => {
                drop(file);
                let _ = std::fs::remove_file(&tmp);
                return Err(UpdateErr::Transport(format!("下载中断：{}", e)));
            }
        };
        if n == 0 {
            break;
        }
        done += n as u64;
        if done > MAX_INSTALLER_BYTES {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(UpdateErr::TooLarge("安装包超过大小上限，已中止".into()));
        }
        hasher.update(&buf[..n]);
        if let Err(e) = std::io::Write::write_all(&mut file, &buf[..n]) {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(UpdateErr::Io(format!("写入安装包失败：{}", e)));
        }
        progress(done, total);
    }
    let _ = std::io::Write::flush(&mut file);
    drop(file);

    // 字节流已经收完，接下来是本地校验（大小、PE 头、sha256）
    UPDATE_STAGE.store(3, Ordering::Relaxed);

    let bail = |tmp: &Path, err: UpdateErr| -> Result<(), UpdateErr> {
        let _ = std::fs::remove_file(tmp);
        Err(err)
    };

    if done < MIN_INSTALLER_BYTES {
        return bail(&tmp, UpdateErr::Transport(format!("下载不完整（只有 {} 字节）", done)));
    }
    if total > 0 && done != total {
        return bail(
            &tmp,
            UpdateErr::Transport(format!("下载不完整（{} / {} 字节）", done, total)),
        );
    }
    // 两种合法安装包：PE（setup.exe 以 MZ 开头）与 MSI（OLE 复合文档头）。
    // 其余内容基本可断定是网关换页或错误页。
    let mut head = [0u8; 8];
    {
        use std::io::Read;
        let mut f = match std::fs::File::open(&tmp) {
            Ok(f) => f,
            Err(e) => return bail(&tmp, UpdateErr::Io(format!("回读安装包失败：{}", e))),
        };
        if let Err(e) = f.read_exact(&mut head) {
            return bail(&tmp, UpdateErr::Io(format!("回读安装包失败：{}", e)));
        }
    }
    let is_pe = head[0] == b'M' && head[1] == b'Z';
    let is_msi = head == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    if !is_pe && !is_msi {
        return bail(&tmp, UpdateErr::BadMagic);
    }
    let digest = hex(&hasher.finalize());
    if !want.eq_ignore_ascii_case(&digest) {
        return bail(
            &tmp,
            UpdateErr::HashMismatch {
                want: want.to_string(),
                got: digest,
            },
        );
    }
    std::fs::rename(&tmp, dest)
        .map_err(|e| UpdateErr::Io(format!("保存安装包失败：{}", e)))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_err() -> UpdateErr {
        UpdateErr::HashMismatch { want: "a".repeat(64), got: "b".repeat(64) }
    }

    fn urls() -> Vec<String> {
        vec!["https://a/1.msi".into(), "https://b/2.msi".into(), "https://c/3.msi".into()]
    }

    #[test]
    fn mirror_attempts_switch_on_transport_error() {
        let mut tried = Vec::new();
        let r = run_mirror_attempts(&urls(), |u, _| {
            tried.push(u.to_string());
            Err(UpdateErr::Transport("连接失败".into()))
        });
        assert!(matches!(r, Err(UpdateErr::Transport(_))));
        assert_eq!(tried.len(), 3, "传输失败应把三个地址都试完");
    }

    #[test]
    fn mirror_attempts_stop_on_content_error() {
        // 校验失败：第一次就停，不再试镜像
        let mut tried = Vec::new();
        let r = run_mirror_attempts(&urls(), |u, _| {
            tried.push(u.to_string());
            Err(hash_err())
        });
        assert!(matches!(r, Err(UpdateErr::HashMismatch { .. })));
        assert_eq!(tried.len(), 1, "摘要不符时换源没有意义");

        // 不是安装包（错误页）：同样立即停
        let mut tried = Vec::new();
        let r = run_mirror_attempts(&urls(), |u, _| {
            tried.push(u.to_string());
            Err(UpdateErr::BadMagic)
        });
        assert!(matches!(r, Err(UpdateErr::BadMagic)));
        assert_eq!(tried.len(), 1);

        // 第一次传输失败、第二次成功：停在第 2 个地址
        let mut tried = Vec::new();
        let r = run_mirror_attempts(&urls(), |u, _| {
            tried.push(u.to_string());
            if u.ends_with("/1.msi") { Err(UpdateErr::Transport("超时".into())) } else { Ok(()) }
        });
        assert!(r.is_ok());
        assert_eq!(tried.len(), 2);
    }
}
