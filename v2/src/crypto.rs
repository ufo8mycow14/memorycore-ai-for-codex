//! Local OS key protection (Windows DPAPI + private DACL) and portable Argon2id/AES-256-GCM crypto.
use crate::McResult;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn sha256_str(text: &str) -> String {
    sha256_bytes(text.as_bytes())
}

pub fn sha256_file(path: &Path) -> McResult<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

pub fn random_key() -> Zeroizing<[u8; KEY_LEN]> {
    Zeroizing::new(random_bytes::<KEY_LEN>())
}

/// Derive a 256-bit key from a user passphrase using Argon2id (64 MiB, 3 iterations, 1 lane).
pub fn derive_migration_key(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
) -> McResult<Zeroizing<[u8; KEY_LEN]>> {
    if passphrase.len() < 8 {
        return Err("migration passphrase must be at least 8 characters".into());
    }
    let params = Params::new(65_536, 3, 1, Some(KEY_LEN))
        .map_err(|e| format!("argon2 params failed: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| format!("argon2 key derivation failed: {e}"))?;
    Ok(out)
}

/// Encrypt bytes with AES-256-GCM + AAD, returning `[nonce(12) || ciphertext+tag]`.
pub fn seal_aead(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> McResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("aes-gcm init failed: {e}"))?;
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "aes-gcm encryption failed")?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt bytes sealed with `seal_aead`.
pub fn open_aead(key: &[u8; KEY_LEN], aad: &[u8], blob: &[u8]) -> McResult<Zeroizing<Vec<u8>>> {
    if blob.len() < NONCE_LEN + 16 {
        return Err("encrypted payload truncated".into());
    }
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("aes-gcm init failed: {e}"))?;
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ct, aad })
        .map_err(|_| "decryption failed (wrong passphrase or corrupted archive)")?;
    Ok(Zeroizing::new(pt))
}

/// Protect a 32-byte vault key for storage on this device (Windows current-user DPAPI).
#[cfg(windows)]
pub fn protect_local_key(raw: &[u8]) -> McResult<Vec<u8>> {
    if raw.len() != KEY_LEN {
        return Err("local vault key must contain exactly 32 bytes".into());
    }
    dpapi_call(raw, false)
}

/// Unprotect a 32-byte vault key on this device (Windows current-user DPAPI).
#[cfg(windows)]
pub fn unprotect_local_key(blob: &[u8]) -> McResult<Zeroizing<Vec<u8>>> {
    let raw = Zeroizing::new(dpapi_call(blob, true)?);
    if raw.len() != KEY_LEN {
        return Err("invalid local vault key length".into());
    }
    Ok(raw)
}

#[cfg(not(windows))]
pub fn protect_local_key(_raw: &[u8]) -> McResult<Vec<u8>> {
    Err("local key protection is unavailable on this platform; refusing to store an unprotected vault key".into())
}

#[cfg(not(windows))]
pub fn unprotect_local_key(_blob: &[u8]) -> McResult<Zeroizing<Vec<u8>>> {
    Err("local key protection is unavailable on this platform; refusing to read an unprotected vault key".into())
}

#[cfg(windows)]
fn dpapi_call(input: &[u8], decrypt: bool) -> McResult<Vec<u8>> {
    use std::ffi::c_void;
    use std::ptr;
    use zeroize::Zeroize;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    let mut in_buf = Zeroizing::new(input.to_vec());
    let in_blob = DataBlob {
        cb_data: u32::try_from(in_buf.len()).map_err(|_| "dpapi input too large")?,
        pb_data: in_buf.as_mut_ptr(),
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    let ok = unsafe {
        if decrypt {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        } else {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        }
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        return Err(if decrypt {
            "Windows DPAPI could not unlock vault key under current user account"
        } else {
            "Windows DPAPI could not protect vault key"
        }
        .into());
    }
    let result = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize);
        let owned = slice.to_vec();
        slice.zeroize();
        LocalFree(out_blob.pb_data as *mut c_void);
        owned
    };
    Ok(result)
}

/// Apply a user-private DACL on Windows (`D:P(A;OICI;FA;;;SID)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`).
#[cfg(windows)]
pub fn harden_private_dir(path: &Path) -> McResult<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::process::Command;
    use std::ptr;

    fs::create_dir_all(path)?;
    let out = Command::new("whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    if !out.status.success() {
        return Err("whoami.exe failed while securing private directory".into());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let sid = stdout
        .split('"')
        .find(|tok| tok.starts_with("S-1-5-"))
        .ok_or("could not parse Windows user SID")?;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            revision: u32,
            sd_out: *mut *mut c_void,
            sd_size: *mut u32,
        ) -> i32;
        fn SetFileSecurityW(file_name: *const u16, security_info: u32, sd: *mut c_void) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    let sddl = format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let path_w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd: *mut c_void = ptr::null_mut();
    let ok_sd = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok_sd == 0 || sd.is_null() {
        return Err("failed to construct Windows private DACL".into());
    }
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    let ok_apply = unsafe {
        SetFileSecurityW(
            path_w.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd,
        )
    };
    unsafe {
        LocalFree(sd);
    }
    if ok_apply == 0 {
        return Err("failed to apply Windows private DACL".into());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn harden_private_dir(path: &Path) -> McResult<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Query Windows local host RAM headroom percentage (0..100).
#[cfg(windows)]
pub fn host_memory_headroom_percent() -> f64 {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    }
    let mut st = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    let ok = unsafe { GlobalMemoryStatusEx(&mut st) };
    if ok == 0 || st.ull_total_phys == 0 {
        return 100.0;
    }
    let avail_pct = (st.ull_avail_phys as f64 / st.ull_total_phys as f64) * 100.0;
    let gb_headroom =
        ((st.ull_avail_phys as f64) / (4.0 * 1024.0 * 1024.0 * 1024.0) * 100.0).min(100.0);
    (avail_pct.max(gb_headroom).clamp(0.0, 100.0) * 100.0).round() / 100.0
}

#[cfg(not(windows))]
pub fn host_memory_headroom_percent() -> f64 {
    100.0
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> McResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_file_name(format!(
        "{}.{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("mc"),
        uuid::Uuid::new_v4().simple()
    ));
    use std::io::Write;
    let mut file = File::create_new(&tmp)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(&tmp);
        return Err(error.into());
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_and_argon2_roundtrip_rejects_wrong_passphrase() {
        let salt = random_bytes::<SALT_LEN>();
        let k1 = derive_migration_key("correct-horse-battery", &salt).unwrap();
        let k2 = derive_migration_key("wrong-horse-battery", &salt).unwrap();
        let ct = seal_aead(&k1, b"mcpack-v2", b"top-secret-vault-key").unwrap();
        let pt = open_aead(&k1, b"mcpack-v2", &ct).unwrap();
        assert_eq!(pt.as_slice(), b"top-secret-vault-key");
        assert!(open_aead(&k2, b"mcpack-v2", &ct).is_err());
        assert!(open_aead(&k1, b"wrong-aad", &ct).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn local_key_dpapi_roundtrip() {
        let raw = random_key();
        let blob = protect_local_key(raw.as_slice()).unwrap();
        let plain = unprotect_local_key(&blob).unwrap();
        assert_eq!(plain.as_slice(), raw.as_slice());
    }

    #[cfg(windows)]
    #[test]
    fn local_key_rejects_incorrect_sizes_and_invalid_blobs() {
        for size in [1, KEY_LEN - 1, KEY_LEN + 1] {
            let invalid = vec![0; size];
            assert!(protect_local_key(&invalid).is_err());
            let blob = dpapi_call(&invalid, false).unwrap();
            assert!(unprotect_local_key(&blob).is_err());
        }
        assert!(unprotect_local_key(b"not a protected key").is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn local_key_protection_fails_closed_without_a_platform_keyring() {
        assert!(protect_local_key(b"synthetic-key").is_err());
        assert!(unprotect_local_key(b"synthetic-key").is_err());
    }
}
