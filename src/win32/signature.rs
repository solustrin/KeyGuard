use crate::models::SignatureStatus;
use crate::win32::{from_wide_slice, to_wide};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::fs;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::LazyLock;
use std::time::UNIX_EPOCH;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, MAX_PATH};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
    CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_FIND_SUBJECT_CERT, CERT_INFO,
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
    CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM, PKCS_7_ASN_ENCODING,
    X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003u32 as i32;
const CRYPT_E_FILE_ERROR: i32 = 0x80092003u32 as i32;
const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B0111u32 as i32;
const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B0004u32 as i32;
const CRYPT_E_SECURITY_SETTINGS: i32 = 0x80092026u32 as i32;
const TRUST_E_BAD_DIGEST: i32 = 0x80096010u32 as i32;
const CERT_E_UNTRUSTEDROOT: i32 = 0x800B0109u32 as i32;
const CERT_E_CHAINING: i32 = 0x800B010Au32 as i32;
const CERT_E_REVOKED: i32 = 0x800B010Cu32 as i32;

/// DRIVER_ACTION_VERIFY ({F750E6C3-38EE-11D1-85E5-00C04FC295EE}) — required subsystem GUID
/// for querying Windows 10/11 system catalog databases (CatRoot).
const DRIVER_ACTION_VERIFY: GUID = GUID {
    data1: 0xF750E6C3,
    data2: 0x38EE,
    data3: 0x11D1,
    data4: [0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

#[derive(Hash, PartialEq, Eq)]
struct CacheKey {
    path_lower: String,
    len: u64,
    mtime_secs: u64,
}

static SIG_CACHE: LazyLock<RwLock<HashMap<CacheKey, SignatureStatus>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

pub fn verify_file_signature(path: &str) -> SignatureStatus {
    if path.is_empty() {
        return SignatureStatus::Unknown;
    }
    let meta = match fs::metadata(path) {
        Ok(m) if m.is_file() => m,
        _ => return SignatureStatus::Unknown,
    };
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let key = CacheKey {
        path_lower: path.to_ascii_lowercase(),
        len: meta.len(),
        mtime_secs,
    };

    if let Some(cached) = SIG_CACHE.read().get(&key) {
        return cached.clone();
    }

    let status = verify_file_signature_uncached(path);
    SIG_CACHE.write().insert(key, status.clone());
    status
}

fn verify_file_signature_uncached(path: &str) -> SignatureStatus {
    // Non-signable container/shortcut/script formats cannot hold Authenticode signatures
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".lnk")
        || lower.ends_with(".url")
        || lower.ends_with(".py")
        || lower.ends_with(".pyw")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
        || lower.ends_with(".ahk")
    {
        return SignatureStatus::Unsigned;
    }

    let wide_path = to_wide(path);

    // 1. Check embedded Authenticode signature via WinVerifyTrust (fast cache-only first)
    let mut embedded_status = verify_embedded_wintrust(&wide_path, true);
    if embedded_status == CERT_E_CHAINING || embedded_status == CERT_E_UNTRUSTEDROOT {
        // Retry once allowing Windows to fetch missing intermediate/root CA certs via AIA/Root Auto-Update
        // (fixes false positives on validly signed EV certs whose intermediate isn't in local cache yet).
        embedded_status = verify_embedded_wintrust(&wide_path, false);
    }
    if embedded_status == 0 {
        let publisher = extract_signer_name(&wide_path).unwrap_or_default();
        return classify_publisher(&publisher);
    }

    // 2. If no embedded signature, check Windows Catalog signatures (SHA256 first, then SHA1)
    if embedded_status == TRUST_E_NOSIGNATURE
        || embedded_status == TRUST_E_SUBJECT_FORM_UNKNOWN
        || embedded_status == CRYPT_E_FILE_ERROR
    {
        if let Some(cat_status) = verify_catalog_signature(path, &wide_path) {
            return cat_status;
        }
        return if embedded_status == CRYPT_E_FILE_ERROR {
            SignatureStatus::Unknown
        } else {
            SignatureStatus::Unsigned
        };
    }

    // 3. Distinguish missing CA chain / expired cert / transient WinTrust codes (file hash intact!)
    //    from actual cryptographic tampering or explicit distrust so valid EV/open-source/offline
    //    binaries can never trigger a false "Tampered Signature" threat.
    let reason = match embedded_status {
        TRUST_E_BAD_DIGEST => "File hash mismatch (binary may be tampered/patched)".to_string(),
        TRUST_E_EXPLICIT_DISTRUST => "Certificate explicitly distrusted".to_string(),
        CERT_E_REVOKED => "Signer certificate has been revoked".to_string(),
        TRUST_E_SUBJECT_NOT_TRUSTED => "Untrusted signer certificate".to_string(),
        CRYPT_E_SECURITY_SETTINGS => "Blocked by Windows security policy".to_string(),
        _ => return SignatureStatus::Unknown,
    };
    SignatureStatus::InvalidOrTampered { reason }
}

fn classify_publisher(publisher: &str) -> SignatureStatus {
    let lower = publisher.to_ascii_lowercase();
    if lower.contains("microsoft corporation")
        || lower.contains("microsoft windows")
        || lower.starts_with("microsoft ")
    {
        SignatureStatus::MicrosoftSigned {
            publisher: publisher.to_string(),
        }
    } else {
        SignatureStatus::TrustedSigned {
            publisher: publisher.to_string(),
        }
    }
}

fn verify_embedded_wintrust(wide_path: &[u16], cache_only: bool) -> i32 {
    unsafe {
        let mut file_info: WINTRUST_FILE_INFO = std::mem::zeroed();
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = wide_path.as_ptr();

        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous = WINTRUST_DATA_0 {
            pFile: &mut file_info,
        };
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = if cache_only {
            WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
        } else {
            WTD_REVOCATION_CHECK_NONE
        };

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            &mut data as *mut _ as *mut _,
        );

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            &mut data as *mut _ as *mut _,
        );

        status
    }
}

fn verify_catalog_signature(path: &str, wide_path: &[u16]) -> Option<SignatureStatus> {
    let file = fs::File::open(Path::new(path)).ok()?;
    let file_handle = file.as_raw_handle() as HANDLE;

    // Try SHA256 catalog database first (Windows 10/11 standard), then SHA1 fallback
    for alg in ["SHA256", "SHA1"] {
        if let Some(status) = try_catalog_with_alg(file_handle, wide_path, alg) {
            return Some(status);
        }
    }
    None
}

fn try_catalog_with_alg(
    file_handle: HANDLE,
    wide_path: &[u16],
    hash_alg: &str,
) -> Option<SignatureStatus> {
    unsafe {
        let wide_alg = to_wide(hash_alg);
        let mut cat_admin: isize = 0;
        if CryptCATAdminAcquireContext2(
            &mut cat_admin,
            &DRIVER_ACTION_VERIFY,
            wide_alg.as_ptr(),
            std::ptr::null(),
            0,
        ) == 0
        {
            return None;
        }

        let mut hash_len: u32 = 0;
        let _ = CryptCATAdminCalcHashFromFileHandle2(
            cat_admin,
            file_handle,
            &mut hash_len,
            std::ptr::null_mut(),
            0,
        );
        if hash_len == 0 || hash_len > 128 {
            CryptCATAdminReleaseContext(cat_admin, 0);
            return None;
        }

        let mut hash_buf = vec![0u8; hash_len as usize];
        if CryptCATAdminCalcHashFromFileHandle2(
            cat_admin,
            file_handle,
            &mut hash_len,
            hash_buf.as_mut_ptr(),
            0,
        ) == 0
        {
            CryptCATAdminReleaseContext(cat_admin, 0);
            return None;
        }

        let member_tag: String = hash_buf.iter().map(|b| format!("{:02X}", b)).collect();
        let wide_tag = to_wide(&member_tag);

        let mut prev_cat: isize = 0;
        let mut verified_status = None;

        // Iterate matching catalogs (a binary can appear in multiple .cat files)
        for _ in 0..8 {
            let cat_ctx = CryptCATAdminEnumCatalogFromHash(
                cat_admin,
                hash_buf.as_mut_ptr(),
                hash_len,
                0,
                &mut prev_cat,
            );
            if cat_ctx == 0 {
                break;
            }
            prev_cat = cat_ctx;

            let mut cat_info: CATALOG_INFO = std::mem::zeroed();
            cat_info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;
            if CryptCATCatalogInfoFromContext(cat_ctx, &mut cat_info, 0) != 0 {
                let mut wtc: WINTRUST_CATALOG_INFO = std::mem::zeroed();
                wtc.cbStruct = std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32;
                wtc.pcwszCatalogFilePath = cat_info.wszCatalogFile.as_ptr();
                wtc.pcwszMemberTag = wide_tag.as_ptr();
                wtc.pcwszMemberFilePath = wide_path.as_ptr();
                wtc.hMemberFile = file_handle;
                wtc.pbCalculatedFileHash = hash_buf.as_mut_ptr();
                wtc.cbCalculatedFileHash = hash_len;

                let mut status = verify_catalog_wintrust(&mut wtc, true);
                if status == CERT_E_CHAINING || status == CERT_E_UNTRUSTEDROOT {
                    status = verify_catalog_wintrust(&mut wtc, false);
                }

                if status == 0 {
                    let publisher = extract_signer_name(&cat_info.wszCatalogFile)
                        .unwrap_or_else(|| "Microsoft Windows".to_string());
                    verified_status = Some(classify_publisher(&publisher));
                    break;
                }
            }
        }

        if prev_cat != 0 {
            CryptCATAdminReleaseCatalogContext(cat_admin, prev_cat, 0);
        }
        CryptCATAdminReleaseContext(cat_admin, 0);
        verified_status
    }
}

unsafe fn verify_catalog_wintrust(wtc: &mut WINTRUST_CATALOG_INFO, cache_only: bool) -> i32 {
    unsafe {
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_CATALOG;
        data.Anonymous = WINTRUST_DATA_0 { pCatalog: wtc };
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = if cache_only {
            WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
        } else {
            WTD_REVOCATION_CHECK_NONE
        };

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            &mut data as *mut _ as *mut _,
        );

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            &mut data as *mut _ as *mut _,
        );
        status
    }
}

fn extract_signer_name(wide_path: &[u16]) -> Option<String> {
    unsafe {
        let mut encoding = 0u32;
        let mut content_type = 0u32;
        let mut format_type = 0u32;
        let mut store: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut msg: *mut core::ffi::c_void = std::ptr::null_mut();

        let ok = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr() as *const _,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &mut encoding,
            &mut content_type,
            &mut format_type,
            &mut store,
            &mut msg,
            std::ptr::null_mut(),
        );

        if ok == 0 || store.is_null() || msg.is_null() {
            if !store.is_null() {
                CertCloseStore(store, 0);
            }
            if !msg.is_null() {
                CryptMsgClose(msg);
            }
            return None;
        }

        let mut signer_size = 0u32;
        let _ = CryptMsgGetParam(
            msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            std::ptr::null_mut(),
            &mut signer_size,
        );

        let mut publisher = None;
        if signer_size > 0 && signer_size < 65536 {
            let mut buf = vec![0u8; signer_size as usize];
            if CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                buf.as_mut_ptr() as *mut _,
                &mut signer_size,
            ) != 0
            {
                let signer_info = &*(buf.as_ptr() as *const CMSG_SIGNER_INFO);
                let mut cert_info: CERT_INFO = std::mem::zeroed();
                cert_info.Issuer = signer_info.Issuer;
                cert_info.SerialNumber = signer_info.SerialNumber;

                let cert_ctx = CertFindCertificateInStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_SUBJECT_CERT,
                    &cert_info as *const _ as *const _,
                    std::ptr::null(),
                );

                if !cert_ctx.is_null() {
                    let mut name_buf = [0u16; MAX_PATH as usize];
                    let chars = CertGetNameStringW(
                        cert_ctx,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        std::ptr::null_mut(),
                        name_buf.as_mut_ptr(),
                        name_buf.len() as u32,
                    );
                    if chars > 1 {
                        publisher = Some(from_wide_slice(&name_buf[..(chars as usize - 1)]));
                    }
                    CertFreeCertificateContext(cert_ctx);
                }
            }
        }

        CertCloseStore(store, 0);
        CryptMsgClose(msg);
        publisher
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_binaries_verify_as_microsoft_signed_never_tampered() {
        let notepad = "C:\\Windows\\System32\\notepad.exe";
        if Path::new(notepad).is_file() {
            let sig = verify_file_signature(notepad);
            assert!(
                sig.is_microsoft(),
                "Expected notepad.exe to verify as MicrosoftSigned, got {:?}",
                sig
            );
        }
    }
}
