//! 凭据存储：Windows DPAPI（当前用户作用域）
//!
//! 与 CUP-Login 的做法一致：UTF-16LE 字节 → `CryptProtectData` → hex 字符串。
//! 换一个 Windows 用户或换一台机器都解不开。

use std::ffi::c_void;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

fn blob_of(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, String> {
    let len = u32::try_from(data.len()).map_err(|_| "凭据过长，超出 DPAPI 上限".to_string())?;
    Ok(CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: data.as_ptr() as *mut u8,
    })
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // 写进同一个 String，避免每个字节都分配一个临时 String
        let _ = write!(s, "{:02x}", b);
    }
    s
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

/// 加密明文，返回 hex 串
pub fn protect(plain: &str) -> Result<String, String> {
    let utf16: Vec<u8> = plain.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let input = blob_of(&utf16)?;
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    // SAFETY: input 指向本栈帧内的 UTF-16 缓冲，其余入参为 null（无附加熵/描述），
    // output 由系统分配、随后用 LocalFree 释放。
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CryptProtectData 失败：{}",
            std::io::Error::last_os_error()
        ));
    }

    // DPAPI 对空明文可能返回零长度及空指针；from_raw_parts 仍要求非空指针。
    let bytes = if output.cbData == 0 {
        &[][..]
    } else {
        // SAFETY: 仅在 cbData > 0 时执行，pbData 是系统分配、长度 cbData 的缓冲区。
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }
    };
    let hex = to_hex(bytes);
    // SAFETY: pbData 由上面的 CryptProtectData/CryptUnprotectData 分配，只释放一次。
    unsafe {
        LocalFree(output.pbData as *mut c_void);
    }
    Ok(hex)
}

/// 解密 hex 串
pub fn unprotect(hex_str: &str) -> Result<String, String> {
    if hex_str.trim().is_empty() {
        return Ok(String::new());
    }
    let raw = from_hex(hex_str).ok_or_else(|| "凭据不是合法 hex".to_string())?;
    let input = blob_of(&raw)?;
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    // SAFETY: input 指向本栈帧内的密文字节，其余入参为 null；output 由系统分配、随后 LocalFree。
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CryptUnprotectData 失败（换过用户或机器？）：{}",
            std::io::Error::last_os_error()
        ));
    }

    // DPAPI 对空明文可能返回零长度及空指针；from_raw_parts 仍要求非空指针。
    let bytes = if output.cbData == 0 {
        &[][..]
    } else {
        // SAFETY: 仅在 cbData > 0 时执行，pbData 是系统分配、长度 cbData 的缓冲区。
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }
    };
    // UTF-16 字节数必然是偶数；奇数说明密文/内存已损坏。
    // 不能交给 chunks_exact 静默丢掉最后一个字节——那会解出一个被截断的密码，
    // 用户看到的是「密码错误」，却完全查不到原因。
    let odd = bytes.len() % 2 != 0;
    let units: Vec<u16> = if odd {
        Vec::new()
    } else {
        bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect()
    };
    let text = if odd {
        Err("DPAPI 返回的字节数不是偶数，凭据可能已损坏".to_string())
    } else {
        String::from_utf16(&units).map_err(|e| e.to_string())
    };
    // SAFETY: pbData 由上面的 CryptProtectData/CryptUnprotectData 分配，只释放一次。
    unsafe {
        LocalFree(output.pbData as *mut c_void);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let secret = "8096019";
        let enc = protect(secret).expect("加密失败");
        assert!(enc.len() > 40);
        assert!(enc.bytes().all(|b| b.is_ascii_hexdigit()));
        let dec = unprotect(&enc).expect("解密失败");
        assert_eq!(dec, secret);
    }

    #[test]
    fn roundtrip_unicode() {
        let secret = "密码中文测试@cmcc";
        let enc = protect(secret).unwrap();
        assert_eq!(unprotect(&enc).unwrap(), secret);
    }

    #[test]
    fn empty_is_empty() {
        assert_eq!(unprotect("").unwrap(), "");
        assert_eq!(unprotect(&protect("").unwrap()).unwrap(), "");
    }

    #[test]
    fn hex_validation_and_case() {
        assert_eq!(from_hex(" 00aAFF "), Some(vec![0, 170, 255]));
        assert_eq!(from_hex("中文"), None);
        assert_eq!(from_hex("0g"), None);
    }

    #[test]
    fn bad_hex_rejected() {
        assert!(unprotect("zzzz").is_err());
        assert!(unprotect("abc").is_err());
    }

    #[test]
    fn garbage_hex_fails_to_decrypt() {
        assert!(unprotect("deadbeef").is_err());
    }
}
