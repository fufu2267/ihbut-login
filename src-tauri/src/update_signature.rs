//! 对清单原始 UTF-8 字节验签，公钥只在构建时固定，不能由更新服务器替换。
use ring::signature::{UnparsedPublicKey, ED25519};

pub const PUBLIC_KEY: Option<&str> = option_env!("IHBUT_UPDATE_PUBLIC_KEY_HEX");

pub fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("签名或公钥不是有效十六进制".into());
    }
    text.as_bytes().chunks_exact(2).map(|pair| {
        u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).map_err(|e| e.to_string())
    }).collect()
}

pub fn verify(payload: &[u8], signature: &str, key: &str) -> Result<(), String> {
    let key = decode_hex(key)?;
    let signature = decode_hex(signature)?;
    if key.len() != 32 || signature.len() != 64 {
        return Err("Ed25519 公钥或签名长度错误".into());
    }
    UnparsedPublicKey::new(&ED25519, key).verify(payload, &signature)
        .map_err(|_| "更新清单签名验证失败，已停止更新".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};

    #[test]
    fn system_tools_use_absolute_system_paths() {
        for name in ["netsh.exe", "schtasks.exe", "getmac.exe", "explorer.exe"] {
            let path = crate::system_tool(name).unwrap();
            assert!(path.is_absolute());
            assert!(path.is_file(), "{}", path.display());
        }
        assert!(crate::system_tool("../other.exe").is_err());
    }

    #[test]
    fn signature_binds_every_manifest_byte() {
        // 测试密钥仅存在内存，不作为发布信任根、不落盘。
        let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap();
        let payload = br#"{"version":"1.0.0","sha256":"abc"}"#;
        let signature = crate::hex(key.sign(payload).as_ref());
        let public = crate::hex(key.public_key().as_ref());
        assert!(verify(payload, &signature, &public).is_ok());
        assert!(verify(b"tampered", &signature, &public).is_err());
        assert!(verify(payload, &signature, &"00".repeat(32)).is_err());
        assert!(verify(payload, "", &public).is_err());
        assert!(decode_hex("非十六进制").is_err());
    }
}
