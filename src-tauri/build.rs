fn main() {
    println!("cargo:rerun-if-env-changed=IHBUT_UPDATE_PUBLIC_KEY_HEX");
    match std::env::var("IHBUT_UPDATE_PUBLIC_KEY_HEX") {
        Ok(key) => assert!(key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()), "IHBUT_UPDATE_PUBLIC_KEY_HEX 必须是 32 字节 Ed25519 公钥的十六进制"),
        Err(std::env::VarError::NotPresent) => println!("cargo:warning=尚未配置可信更新公钥：保留 HTTPS + SHA256 更新，发布者验签未启用"),
        Err(e) => panic!("更新公钥配置错误：{}", e),
    }
    tauri_build::build()
}
