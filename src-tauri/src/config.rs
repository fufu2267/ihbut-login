//! 配置与凭据
//!
//! - 配置：`%APPDATA%\iHBUT-Login\config.json`
//! - 凭据：`%LOCALAPPDATA%\iHBUT-Login\.cred`（DPAPI 密文）
//!
//! 日志见 `logx.rs`。

use crate::credential;
use crate::eportal::{Operator, DEFAULT_PORTAL_HOST};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

pub const APP_DIR: &str = "iHBUT-Login";

/// 内置更新源。
///
/// 2026-12 起走挂在自建域名的 Pages 站点：`*.pages.dev` 在国内经常连不上，
/// 那样自动更新对所有校内用户等于失效。域名和证书由 Cloudflare 管，
/// 内容仍是同一个 Pages 项目，两个域名逐字节一致。
pub const UPDATE_URL: &str = "https://ihbut.hzhloverx.kdns.fr/version.json";

/// 上一版内置的更新源。
///
/// `updateUrl` 是写进 `config.json` 的，只改默认值对已装用户完全无效——
/// 他们的配置里还存着旧地址。加载时按这个值做一次迁移。
pub const LEGACY_UPDATE_URL: &str = "https://ihbut-update.pages.dev/version.json";

/// 用户可调配置。界面上只暴露学号和运营商，其余是内部参数。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppConfig {
    pub portal_host: String,
    pub portal_port: u16,
    pub user: String,
    pub operator: Operator,
    pub auto_start: bool,
    /// 开机自动连接的 Wi-Fi 名称（校园网 SSID）
    pub ssid: String,
    /// 认证失败时是否先巡查并重连 Wi-Fi
    pub wifi_auto: bool,
    /// 更新信息 JSON 的地址；留空则不检查更新
    pub update_url: String,
    /// 本机随机标识，首次上报时生成；与硬件无关，删配置即换新
    pub install_id: String,
    /// 复核一直未就绪时，注销掉半登录会话再登一次。
    ///
    /// **实验开关，默认关**：注销会真的踢掉会话，只有门户处于"受理了但查不出
    /// 用户信息"的脏状态时才划算。默认关是为了先真机验证，确认不会误伤
    /// "只是慢"的正常登录。手工改 `config.json` 的 `loginSelfHeal` 打开。
    pub login_self_heal: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            portal_host: DEFAULT_PORTAL_HOST.to_string(),
            portal_port: 80,
            user: String::new(),
            operator: Operator::Yd,
            auto_start: false,
            ssid: "iHBUT".to_string(),
            wifi_auto: true,
            update_url: UPDATE_URL.to_string(),
            install_id: String::new(),
            login_self_heal: false,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CredentialFile {
    #[serde(default)]
    password: String,
    /// 这段密码属于哪个账号。
    ///
    /// 账号和密码分处两个文件，写入不可能跨文件原子完成；把账号一起写进凭据，
    /// 落盘的凭据自身就是自洽的。配置写失败时 `load_bound_user` 仍能拿到正确账号，
    /// 不会出现"旧账号配新密码"这种既登不上又看不出原因的残留状态。
    #[serde(default)]
    user: String,
}

pub fn appdata_dir() -> Result<PathBuf, String> {
    let base = std::env::var("APPDATA")
        .or_else(|_| std::env::var("LOCALAPPDATA"))
        .map_err(|_| "取不到 APPDATA 环境变量".to_string())?;
    let dir = PathBuf::from(base).join(APP_DIR);
    fs::create_dir_all(&dir).map_err(|e| format!("创建配置目录失败：{}", e))?;
    Ok(dir)
}

pub fn local_dir() -> Result<PathBuf, String> {
    let base = std::env::var("LOCALAPPDATA").map_err(|_| "取不到 LOCALAPPDATA".to_string())?;
    let dir = PathBuf::from(base).join(APP_DIR);
    fs::create_dir_all(&dir).map_err(|e| format!("创建数据目录失败：{}", e))?;
    Ok(dir)
}

fn config_path() -> Result<PathBuf, String> {
    Ok(appdata_dir()?.join("config.json"))
}

fn credential_path() -> Result<PathBuf, String> {
    Ok(local_dir()?.join(".cred"))
}

pub fn load_config() -> AppConfig {
    try_load_config().unwrap_or_default()
}

pub(crate) fn try_load_config() -> Result<AppConfig, String> {
    read_config_at(&config_path()?)
}

fn read_config_at(path: &std::path::Path) -> Result<AppConfig, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AppConfig::default()),
        Err(e) => return Err(format!("读取配置失败：{}", e)),
    };
    let mut cfg: AppConfig = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("解析配置失败：{}", e))?;
    // 兜底：界面上没有 SSID 输入项，一旦配置里被写成空串，
    // 开机巡查会直接放弃（日志写"未配置目标 SSID"），用户无从恢复。
    if cfg.ssid.trim().is_empty() {
        cfg.ssid = AppConfig::default().ssid;
    }
    migrate_update_url(&mut cfg);
    Ok(cfg)
}

/// 把「还是旧默认值」的更新源迁到新域名。
///
/// 只认字符串完全相等（忽略首尾空白）：用户自己改过的地址，哪怕正好也指向
/// pages.dev，都表示他有意选择，不覆盖。迁移只改内存里的值，不必立刻写盘——
/// 下一次保存设置自然会落盘；在那之前每次加载都会得到同一个结果。
fn migrate_update_url(cfg: &mut AppConfig) {
    if cfg.update_url.trim() == LEGACY_UPDATE_URL {
        cfg.update_url = UPDATE_URL.to_string();
    }
}

/// 在目标目录独占创建临时文件，刷盘后替换，读者只会看到完整的旧版或新版。
fn write_atomic(path: &std::path::Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let (tmp, mut file) = loop {
        let tmp = path.with_extension(format!(
            "{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("创建临时文件失败：{}", e)),
        }
    };
    let result = (|| {
        file.write_all(text.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("写入临时文件失败：{}", e))?;
        drop(file);
        fs::rename(&tmp, path).map_err(|e| format!("替换文件失败：{}", e))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// 读-改-写在同一把锁里完成。
///
/// `login` 和 `set_settings` 都会改配置，如果各自「读出来、改一个字段、整份写回」，
/// 并发时后写的会盖掉先写的改动（比如登录成功保存学号的同时你在改运营商）。
pub fn update<F: FnOnce(&mut AppConfig)>(f: F) -> Result<AppConfig, String> {
    let _guard = write_lock();
    let mut cfg = try_load_config()?;
    f(&mut cfg);
    save_unlocked(&cfg)?;
    Ok(cfg)
}

fn save_unlocked(cfg: &AppConfig) -> Result<(), String> {
    let path = config_path()?;
    let text = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    write_atomic(&path, &text)
}

/// 配置与凭据的写入串行化，避免并发覆盖
fn write_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::{Mutex, OnceLock};
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// 读取已保存的明文密码；没有则返回空串
pub fn load_password() -> String {
    load_credential().map(|c| c.password).unwrap_or_default()
}

/// 凭据里绑定的账号；老版本凭据没有这个字段，返回空串由调用方回退到配置。
pub fn load_bound_user() -> String {
    load_credential().map(|c| c.user).unwrap_or_default()
}

fn load_credential() -> Option<CredentialFile> {
    let path = credential_path().ok()?;
    let text = fs::read_to_string(&path).ok()?;
    let mut file: CredentialFile = serde_json::from_str(&text).ok()?;
    file.password = credential::unprotect(&file.password).unwrap_or_default();
    Some(file)
}

/// 不取锁：调用方必须已持有 `write_lock`。
fn write_credential(user: &str, plain: &str) -> Result<(), String> {
    let path = credential_path()?;
    let enc = credential::protect(plain)?;
    let file = CredentialFile {
        password: enc,
        user: user.to_string(),
    };
    let text = serde_json::to_string(&file).map_err(|e| e.to_string())?;
    write_atomic(&path, &text)
}

/// 账号、运营商和密码一起提交。
///
/// 顺序有意为之：先写凭据（自带账号，落盘即自洽），再写配置。第二步失败时
/// 下一次 `--auto` 会以凭据里的账号为准，仍然能正常登录。
pub fn save_credentials(user: &str, operator: Operator, plain: &str) -> Result<(), String> {
    let _guard = write_lock();
    write_credential(user, plain)?;
    let mut cfg = try_load_config()?;
    cfg.user = user.to_string();
    cfg.operator = operator;
    save_unlocked(&cfg)
}

pub fn has_password() -> bool {
    // 不能只看文件在不在：换了 Windows 用户、换了机器或文件损坏时 DPAPI 解不开，
    // load_password() 返回空。此时若仍报「已保存」，界面就不会显示引导卡，
    // 而 --auto 会报「配置缺失」，两处状态互相矛盾。
    !load_password().is_empty()
}

#[cfg(test)]
mod wifi_fields_compat {
    use super::*;

    #[test]
    fn old_config_without_new_fields_still_loads() {
        // 旧配置文件没有 ssid / wifiAuto，反序列化应回落到默认值
        let json = r#"{"portalHost":"172.16.54.18","portalPort":80,"user":"20250000000","operator":"YD","autoStart":true}"#;
        let cfg: AppConfig = serde_json::from_str(json).expect("旧配置应能解析");
        assert_eq!(cfg.ssid, "iHBUT");
        assert!(cfg.wifi_auto);
        assert!(cfg.auto_start);
        // 自愈是实验开关，旧配置里没有这个字段时必须落在关闭状态
        assert!(!cfg.login_self_heal);
    }

    #[test]
    fn new_fields_roundtrip() {
        let cfg = AppConfig {
            ssid: "iHBUT-5G".to_string(),
            wifi_auto: false,
            ..Default::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let back: AppConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.ssid, "iHBUT-5G");
        assert!(!back.wifi_auto);
    }

    #[test]
    fn legacy_update_url_is_migrated_to_the_new_domain() {
        // 已装用户的 config.json 里存的是旧默认值，只改 Default 对他们无效
        let mut cfg = AppConfig {
            update_url: LEGACY_UPDATE_URL.to_string(),
            ..Default::default()
        };
        migrate_update_url(&mut cfg);
        assert_eq!(cfg.update_url, UPDATE_URL);

        // 前后带空白（手改配置留下的）也要认出来
        let mut padded = AppConfig {
            update_url: format!("  {}  ", LEGACY_UPDATE_URL),
            ..Default::default()
        };
        migrate_update_url(&mut padded);
        assert_eq!(padded.update_url, UPDATE_URL);

        // 自己填的地址不动，哪怕它也指向 pages.dev
        let custom = "https://ihbut-update.pages.dev/my-own.json".to_string();
        let mut cfg = AppConfig {
            update_url: custom.clone(),
            ..Default::default()
        };
        migrate_update_url(&mut cfg);
        assert_eq!(cfg.update_url, custom);

        // 留空表示用户关掉了更新检查，不能被"恢复"成默认值
        let mut off = AppConfig {
            update_url: String::new(),
            ..Default::default()
        };
        migrate_update_url(&mut off);
        assert!(off.update_url.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_persistence_and_corrupt_config() {
        let dir = std::env::temp_dir().join(format!(
            "ihbut-config-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("config.json");
        let text = "\u{feff}{\"user\":\"123\",\"autoStart\":true,\"ssid\":\" \"}";
        write_atomic(&path, text).unwrap();
        let cfg = read_config_at(&path).unwrap();
        assert_eq!(cfg.user, "123");
        assert!(cfg.auto_start);
        assert_eq!(cfg.ssid, "iHBUT");
        write_atomic(&path, "{broken").unwrap();
        assert!(read_config_at(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{broken");
        let cred_path = dir.join(".cred");
        let encrypted = credential::protect("测试密码").unwrap();
        write_atomic(
            &cred_path,
            &serde_json::to_string(&CredentialFile {
                password: encrypted,
                user: "123".to_string(),
            })
            .unwrap(),
        )
        .unwrap();
        let saved: CredentialFile =
            serde_json::from_str(&fs::read_to_string(&cred_path).unwrap()).unwrap();
        assert_eq!(credential::unprotect(&saved.password).unwrap(), "测试密码");
        assert_eq!(saved.user, "123", "凭据要记住自己属于哪个账号");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_replace_cleans_temporary_file() {
        let dir =
            std::env::temp_dir().join(format!("ihbut-failed-write-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let target = dir.join("existing-directory");
        fs::create_dir(&target).unwrap();
        assert!(write_atomic(&target, "data").is_err());
        assert!(target.is_dir());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_atomic_writes_leave_complete_file() {
        let dir = std::env::temp_dir().join(format!("ihbut-atomic-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("config.json");
        std::thread::scope(|scope| {
            for i in 0..8 {
                let path = &path;
                scope
                    .spawn(move || write_atomic(path, &format!("{{\"user\":\"{}\"}}", i)).unwrap());
            }
        });
        assert!(read_config_at(&path).is_ok());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn default_config_sane() {
        let c = AppConfig::default();
        assert_eq!(c.portal_host, DEFAULT_PORTAL_HOST);
        assert_eq!(c.operator, Operator::Yd);
        assert_eq!(c.portal_port, 80);
    }

    #[test]
    fn config_roundtrip_json() {
        let c = AppConfig::default();
        let text = serde_json::to_string(&c).unwrap();
        let back: AppConfig = serde_json::from_str(&text).unwrap();
        assert_eq!(back.portal_host, c.portal_host);
        assert_eq!(back.operator, c.operator);
    }

    #[test]
    fn operator_serializes_as_code() {
        let c = AppConfig {
            operator: Operator::Dx,
            ..Default::default()
        };
        let text = serde_json::to_string(&c).unwrap();
        assert!(text.contains("\"operator\":\"DX\""));
    }

    #[test]
    fn config_tolerates_missing_fields() {
        // 旧版本配置里没有 autoStart 字段，不应导致整体解析失败
        let text = r#"{"portalHost":"172.16.54.18","portalPort":80,"user":"123","operator":"YD"}"#;
        let cfg: AppConfig = serde_json::from_str(text).unwrap();
        assert_eq!(cfg.user, "123");
        assert_eq!(cfg.operator, Operator::Yd);
    }
}
