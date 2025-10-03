use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;
use serde_json;
use anyhow::Result;
use sha2::{Sha256, Sha512, Digest};
use hmac::{Hmac, Mac};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use argon2::password_hash::{rand_core::OsRng, SaltString};
use aes_gcm::{Aes256Gcm, Key, Nonce, KeyInit};
use aes_gcm::aead::{Aead, generic_array::GenericArray};
use rand::RngCore;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use ed25519_dalek::{Keypair as Ed25519Keypair, PublicKey as Ed25519PublicKey, SecretKey as Ed25519SecretKey, Signature, Signer, Verifier};
use chacha20poly1305::{ChaCha20Poly1305, Key as ChaChaKey, Nonce as ChaChaNonce};
use chacha20poly1305::aead::{Aead as ChaChaAead, KeyInit as ChaChaKeyInit};
use blake3::Hasher as Blake3Hasher;

#[repr(C)]
pub struct CryptoResult {
    pub data: *mut c_char,
    pub len: usize,
    pub status: c_int,
}

impl CryptoResult {
    fn success(data: String) -> Box<CryptoResult> {
        let c_string = CString::new(data).unwrap_or_else(|_| CString::new("").unwrap());
        let len = c_string.as_bytes().len();
        Box::new(CryptoResult {
            data: c_string.into_raw(),
            len,
            status: 0,
        })
    }

    fn error(status: c_int) -> Box<CryptoResult> {
        Box::new(CryptoResult {
            data: ptr::null_mut(),
            len: 0,
            status,
        })
    }
}

/// Generate secure random bytes
#[no_mangle]
pub extern "C" fn crypto_random_bytes(length: c_int) -> *mut CryptoResult {
    if length <= 0 || length > 1024 {
        return Box::into_raw(CryptoResult::error(-1));
    }

    match generate_random_bytes(length as usize) {
        Ok(bytes) => {
            let encoded = base64::encode(bytes);
            Box::into_raw(CryptoResult::success(encoded))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-2)),
    }
}

/// Hash data using SHA256
#[no_mangle]
pub extern "C" fn crypto_sha256(data: *const c_char) -> *mut CryptoResult {
    if data.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let hash = sha256_hash(data_str.as_bytes());
    let encoded = hex::encode(hash);
    Box::into_raw(CryptoResult::success(encoded))
}

/// Hash data using SHA512
#[no_mangle]
pub extern "C" fn crypto_sha512(data: *const c_char) -> *mut CryptoResult {
    if data.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let hash = sha512_hash(data_str.as_bytes());
    let encoded = hex::encode(hash);
    Box::into_raw(CryptoResult::success(encoded))
}

/// Generate HMAC-SHA256
#[no_mangle]
pub extern "C" fn crypto_hmac_sha256(
    data: *const c_char,
    key: *const c_char,
) -> *mut CryptoResult {
    if data.is_null() || key.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let key_str = match unsafe { CStr::from_ptr(key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-3)),
    };

    match hmac_sha256(data_str.as_bytes(), key_str.as_bytes()) {
        Ok(mac) => {
            let encoded = hex::encode(mac);
            Box::into_raw(CryptoResult::success(encoded))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-4)),
    }
}

/// Hash password using Argon2
#[no_mangle]
pub extern "C" fn crypto_argon2_hash(password: *const c_char) -> *mut CryptoResult {
    if password.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let password_str = match unsafe { CStr::from_ptr(password) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    match argon2_hash_password(password_str) {
        Ok(hash) => Box::into_raw(CryptoResult::success(hash)),
        Err(_) => Box::into_raw(CryptoResult::error(-3)),
    }
}

/// Verify password against Argon2 hash
#[no_mangle]
pub extern "C" fn crypto_argon2_verify(
    password: *const c_char,
    hash: *const c_char,
) -> *mut CryptoResult {
    if password.is_null() || hash.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let password_str = match unsafe { CStr::from_ptr(password) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let hash_str = match unsafe { CStr::from_ptr(hash) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-3)),
    };

    match argon2_verify_password(password_str, hash_str) {
        Ok(is_valid) => {
            let result = serde_json::json!({
                "valid": is_valid
            });
            Box::into_raw(CryptoResult::success(result.to_string()))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-4)),
    }
}

/// Encrypt data using AES-256-GCM
#[no_mangle]
pub extern "C" fn crypto_aes_encrypt(
    data: *const c_char,
    key: *const c_char,
) -> *mut CryptoResult {
    if data.is_null() || key.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let key_str = match unsafe { CStr::from_ptr(key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-3)),
    };

    match aes_encrypt(data_str.as_bytes(), key_str.as_bytes()) {
        Ok((ciphertext, nonce)) => {
            let result = serde_json::json!({
                "ciphertext": base64::encode(ciphertext),
                "nonce": base64::encode(nonce)
            });
            Box::into_raw(CryptoResult::success(result.to_string()))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-4)),
    }
}

/// Decrypt data using AES-256-GCM
#[no_mangle]
pub extern "C" fn crypto_aes_decrypt(
    ciphertext: *const c_char,
    nonce: *const c_char,
    key: *const c_char,
) -> *mut CryptoResult {
    if ciphertext.is_null() || nonce.is_null() || key.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let ciphertext_str = match unsafe { CStr::from_ptr(ciphertext) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let nonce_str = match unsafe { CStr::from_ptr(nonce) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-3)),
    };

    let key_str = match unsafe { CStr::from_ptr(key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-4)),
    };

    let ciphertext_bytes = match base64::decode(ciphertext_str) {
        Ok(bytes) => bytes,
        Err(_) => return Box::into_raw(CryptoResult::error(-5)),
    };

    let nonce_bytes = match base64::decode(nonce_str) {
        Ok(bytes) => bytes,
        Err(_) => return Box::into_raw(CryptoResult::error(-6)),
    };

    match aes_decrypt(&ciphertext_bytes, &nonce_bytes, key_str.as_bytes()) {
        Ok(plaintext) => {
            let plaintext_str = String::from_utf8_lossy(&plaintext).to_string();
            Box::into_raw(CryptoResult::success(plaintext_str))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-7)),
    }
}

/// Generate UUID v4
#[no_mangle]
pub extern "C" fn crypto_uuid_v4() -> *mut CryptoResult {
    let uuid = uuid::Uuid::new_v4();
    Box::into_raw(CryptoResult::success(uuid.to_string()))
}

/// Generate X25519 keypair for encryption
#[no_mangle]
pub extern "C" fn crypto_x25519_generate_keypair() -> *mut CryptoResult {
    match x25519_generate_keypair() {
        Ok(keypair) => {
            let result = serde_json::json!({
                "private_key": keypair.0,
                "public_key": keypair.1,
                "algorithm": "x25519"
            });
            Box::into_raw(CryptoResult::success(result.to_string()))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-1)),
    }
}

/// Generate Ed25519 keypair for signing
#[no_mangle]
pub extern "C" fn crypto_ed25519_generate_keypair() -> *mut CryptoResult {
    match ed25519_generate_keypair() {
        Ok(keypair) => {
            let result = serde_json::json!({
                "private_key": keypair.0,
                "public_key": keypair.1,
                "algorithm": "ed25519"
            });
            Box::into_raw(CryptoResult::success(result.to_string()))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-1)),
    }
}

/// Encrypt data using X25519 + ChaCha20Poly1305 (Halite-style)
#[no_mangle]
pub extern "C" fn crypto_curve25519_encrypt(
    data: *const c_char,
    recipient_public_key: *const c_char,
) -> *mut CryptoResult {
    if data.is_null() || recipient_public_key.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let public_key_str = match unsafe { CStr::from_ptr(recipient_public_key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-3)),
    };

    match curve25519_encrypt(data_str.as_bytes(), public_key_str) {
        Ok((ciphertext, ephemeral_public_key)) => {
            let result = serde_json::json!({
                "ciphertext": base64::encode(ciphertext),
                "ephemeral_public_key": ephemeral_public_key,
                "algorithm": "x25519_chacha20poly1305"
            });
            Box::into_raw(CryptoResult::success(result.to_string()))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-4)),
    }
}

/// Decrypt data using X25519 + ChaCha20Poly1305 (Halite-style)
#[no_mangle]
pub extern "C" fn crypto_curve25519_decrypt(
    ciphertext: *const c_char,
    ephemeral_public_key: *const c_char,
    recipient_private_key: *const c_char,
) -> *mut CryptoResult {
    if ciphertext.is_null() || ephemeral_public_key.is_null() || recipient_private_key.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let ciphertext_str = match unsafe { CStr::from_ptr(ciphertext) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let ephemeral_key_str = match unsafe { CStr::from_ptr(ephemeral_public_key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-3)),
    };

    let private_key_str = match unsafe { CStr::from_ptr(recipient_private_key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-4)),
    };

    let ciphertext_bytes = match base64::decode(ciphertext_str) {
        Ok(bytes) => bytes,
        Err(_) => return Box::into_raw(CryptoResult::error(-5)),
    };

    match curve25519_decrypt(&ciphertext_bytes, ephemeral_key_str, private_key_str) {
        Ok(plaintext) => {
            let plaintext_str = String::from_utf8_lossy(&plaintext).to_string();
            Box::into_raw(CryptoResult::success(plaintext_str))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-6)),
    }
}

/// Seal data with authenticated encryption (X25519 + ChaCha20Poly1305 + Ed25519 signature)
#[no_mangle]
pub extern "C" fn crypto_seal(
    data: *const c_char,
    recipient_public_key: *const c_char,
    sender_private_key: *const c_char,
) -> *mut CryptoResult {
    if data.is_null() || recipient_public_key.is_null() || sender_private_key.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let recipient_key_str = match unsafe { CStr::from_ptr(recipient_public_key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-3)),
    };

    let sender_key_str = match unsafe { CStr::from_ptr(sender_private_key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-4)),
    };

    match seal_data(data_str.as_bytes(), recipient_key_str, sender_key_str) {
        Ok((sealed_data, ephemeral_public_key, signature)) => {
            let result = serde_json::json!({
                "sealed_data": base64::encode(sealed_data),
                "ephemeral_public_key": ephemeral_public_key,
                "signature": base64::encode(signature),
                "algorithm": "x25519_chacha20poly1305_ed25519"
            });
            Box::into_raw(CryptoResult::success(result.to_string()))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-5)),
    }
}

/// Unseal data with authenticated decryption (X25519 + ChaCha20Poly1305 + Ed25519 verification)
#[no_mangle]
pub extern "C" fn crypto_unseal(
    sealed_data: *const c_char,
    ephemeral_public_key: *const c_char,
    signature: *const c_char,
    recipient_private_key: *const c_char,
    sender_public_key: *const c_char,
) -> *mut CryptoResult {
    if sealed_data.is_null() || ephemeral_public_key.is_null() || signature.is_null() || 
       recipient_private_key.is_null() || sender_public_key.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let sealed_data_str = match unsafe { CStr::from_ptr(sealed_data) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let ephemeral_key_str = match unsafe { CStr::from_ptr(ephemeral_public_key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-3)),
    };

    let signature_str = match unsafe { CStr::from_ptr(signature) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-4)),
    };

    let recipient_key_str = match unsafe { CStr::from_ptr(recipient_private_key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-5)),
    };

    let sender_key_str = match unsafe { CStr::from_ptr(sender_public_key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-6)),
    };

    let sealed_bytes = match base64::decode(sealed_data_str) {
        Ok(bytes) => bytes,
        Err(_) => return Box::into_raw(CryptoResult::error(-7)),
    };

    let signature_bytes = match base64::decode(signature_str) {
        Ok(bytes) => bytes,
        Err(_) => return Box::into_raw(CryptoResult::error(-8)),
    };

    match unseal_data(&sealed_bytes, ephemeral_key_str, &signature_bytes, recipient_key_str, sender_key_str) {
        Ok(plaintext) => {
            let plaintext_str = String::from_utf8_lossy(&plaintext).to_string();
            Box::into_raw(CryptoResult::success(plaintext_str))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-9)),
    }
}

/// Sign data using Ed25519
#[no_mangle]
pub extern "C" fn crypto_ed25519_sign(
    data: *const c_char,
    private_key: *const c_char,
) -> *mut CryptoResult {
    if data.is_null() || private_key.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let private_key_str = match unsafe { CStr::from_ptr(private_key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-3)),
    };

    match ed25519_sign(data_str.as_bytes(), private_key_str) {
        Ok(signature) => {
            let result = serde_json::json!({
                "signature": base64::encode(signature),
                "algorithm": "ed25519"
            });
            Box::into_raw(CryptoResult::success(result.to_string()))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-4)),
    }
}

/// Verify signature using Ed25519
#[no_mangle]
pub extern "C" fn crypto_ed25519_verify(
    data: *const c_char,
    signature: *const c_char,
    public_key: *const c_char,
) -> *mut CryptoResult {
    if data.is_null() || signature.is_null() || public_key.is_null() {
        return Box::into_raw(CryptoResult::error(-1));
    }

    let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-2)),
    };

    let signature_str = match unsafe { CStr::from_ptr(signature) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-3)),
    };

    let public_key_str = match unsafe { CStr::from_ptr(public_key) }.to_str() {
        Ok(s) => s,
        Err(_) => return Box::into_raw(CryptoResult::error(-4)),
    };

    let signature_bytes = match base64::decode(signature_str) {
        Ok(bytes) => bytes,
        Err(_) => return Box::into_raw(CryptoResult::error(-5)),
    };

    match ed25519_verify(data_str.as_bytes(), &signature_bytes, public_key_str) {
        Ok(is_valid) => {
            let result = serde_json::json!({
                "valid": is_valid,
                "algorithm": "ed25519"
            });
            Box::into_raw(CryptoResult::success(result.to_string()))
        }
        Err(_) => Box::into_raw(CryptoResult::error(-6)),
    }
}

/// Free CryptoResult memory
#[no_mangle]
pub extern "C" fn free_crypto_result(result: *mut CryptoResult) {
    if result.is_null() {
        return;
    }

    unsafe {
        let result = Box::from_raw(result);
        if !result.data.is_null() {
            let _ = CString::from_raw(result.data);
        }
    }
}

/// Get crypto capabilities
#[no_mangle]
pub extern "C" fn get_crypto_capabilities() -> c_int {
    // Bit flags: 1=sha256, 2=sha512, 4=hmac, 8=argon2, 16=aes, 32=random, 64=uuid, 
    //            128=x25519, 256=ed25519, 512=curve25519_encrypt, 1024=seal_unseal
    1 | 2 | 4 | 8 | 16 | 32 | 64 | 128 | 256 | 512 | 1024
}

// Internal implementations

fn generate_random_bytes(length: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; length];
    rand::thread_rng().fill_bytes(&mut bytes);
    Ok(bytes)
}

fn sha256_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

fn sha512_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

fn hmac_sha256(data: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(key)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn argon2_hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let password_hash = argon2.hash_password(password.as_bytes(), &salt)?;
    Ok(password_hash.to_string())
}

fn argon2_verify_password(password: &str, hash: &str) -> Result<bool> {
    let parsed_hash = PasswordHash::new(hash)?;
    let argon2 = Argon2::default();
    
    match argon2.verify_password(password.as_bytes(), &parsed_hash) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

fn aes_encrypt(data: &[u8], key: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    // Create a 256-bit key from the input key
    let mut key_bytes = [0u8; 32];
    let key_hash = sha256_hash(key);
    key_bytes.copy_from_slice(&key_hash[..32]);
    
    let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);
    
    // Generate random nonce
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    
    let ciphertext = cipher.encrypt(nonce, data)?;
    
    Ok((ciphertext, nonce_bytes.to_vec()))
}

fn aes_decrypt(ciphertext: &[u8], nonce: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    // Create a 256-bit key from the input key
    let mut key_bytes = [0u8; 32];
    let key_hash = sha256_hash(key);
    key_bytes.copy_from_slice(&key_hash[..32]);
    
    let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);
    
    if nonce.len() != 12 {
        return Err(anyhow::anyhow!("Invalid nonce length"));
    }
    
    let nonce = Nonce::from_slice(nonce);
    let plaintext = cipher.decrypt(nonce, ciphertext)?;
    
    Ok(plaintext)
}

// Curve25519 (X25519) and Ed25519 implementations

fn x25519_generate_keypair() -> Result<(String, String)> {
    let private_key = StaticSecret::new(&mut OsRng);
    let public_key = X25519PublicKey::from(&private_key);
    
    Ok((
        base64::encode(private_key.to_bytes()),
        base64::encode(public_key.as_bytes())
    ))
}

fn ed25519_generate_keypair() -> Result<(String, String)> {
    let keypair = Ed25519Keypair::generate(&mut OsRng);
    
    Ok((
        base64::encode(keypair.secret.to_bytes()),
        base64::encode(keypair.public.to_bytes())
    ))
}

fn curve25519_encrypt(data: &[u8], recipient_public_key: &str) -> Result<(Vec<u8>, String)> {
    // Decode recipient's public key
    let recipient_public_bytes = base64::decode(recipient_public_key)?;
    if recipient_public_bytes.len() != 32 {
        return Err(anyhow::anyhow!("Invalid public key length"));
    }
    
    let mut recipient_public_array = [0u8; 32];
    recipient_public_array.copy_from_slice(&recipient_public_bytes);
    let recipient_public = X25519PublicKey::from(recipient_public_array);
    
    // Generate ephemeral keypair
    let ephemeral_secret = EphemeralSecret::new(&mut OsRng);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);
    
    // Perform ECDH to get shared secret
    let shared_secret = ephemeral_secret.diffie_hellman(&recipient_public);
    
    // Derive ChaCha20Poly1305 key using BLAKE3
    let mut hasher = Blake3Hasher::new();
    hasher.update(shared_secret.as_bytes());
    hasher.update(ephemeral_public.as_bytes());
    hasher.update(recipient_public.as_bytes());
    let key_material = hasher.finalize();
    
    let key = ChaChaKey::from_slice(&key_material.as_bytes()[..32]);
    let cipher = ChaCha20Poly1305::new(key);
    
    // Generate random nonce
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = ChaChaNonce::from_slice(&nonce_bytes);
    
    // Encrypt the data
    let ciphertext = cipher.encrypt(nonce, data)?;
    
    // Prepend nonce to ciphertext
    let mut result = Vec::with_capacity(12 + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);
    
    Ok((result, base64::encode(ephemeral_public.as_bytes())))
}

fn curve25519_decrypt(ciphertext: &[u8], ephemeral_public_key: &str, recipient_private_key: &str) -> Result<Vec<u8>> {
    if ciphertext.len() < 12 {
        return Err(anyhow::anyhow!("Ciphertext too short"));
    }
    
    // Decode keys
    let ephemeral_public_bytes = base64::decode(ephemeral_public_key)?;
    let recipient_private_bytes = base64::decode(recipient_private_key)?;
    
    if ephemeral_public_bytes.len() != 32 || recipient_private_bytes.len() != 32 {
        return Err(anyhow::anyhow!("Invalid key length"));
    }
    
    let mut ephemeral_public_array = [0u8; 32];
    ephemeral_public_array.copy_from_slice(&ephemeral_public_bytes);
    let ephemeral_public = X25519PublicKey::from(ephemeral_public_array);
    
    let mut recipient_private_array = [0u8; 32];
    recipient_private_array.copy_from_slice(&recipient_private_bytes);
    let recipient_private = StaticSecret::from(recipient_private_array);
    
    let recipient_public = X25519PublicKey::from(&recipient_private);
    
    // Perform ECDH to get shared secret
    let shared_secret = recipient_private.diffie_hellman(&ephemeral_public);
    
    // Derive ChaCha20Poly1305 key using BLAKE3
    let mut hasher = Blake3Hasher::new();
    hasher.update(shared_secret.as_bytes());
    hasher.update(ephemeral_public.as_bytes());
    hasher.update(recipient_public.as_bytes());
    let key_material = hasher.finalize();
    
    let key = ChaChaKey::from_slice(&key_material.as_bytes()[..32]);
    let cipher = ChaCha20Poly1305::new(key);
    
    // Extract nonce and ciphertext
    let nonce = ChaChaNonce::from_slice(&ciphertext[..12]);
    let encrypted_data = &ciphertext[12..];
    
    // Decrypt the data
    let plaintext = cipher.decrypt(nonce, encrypted_data)?;
    
    Ok(plaintext)
}

fn seal_data(data: &[u8], recipient_public_key: &str, sender_private_key: &str) -> Result<(Vec<u8>, String, Vec<u8>)> {
    // First encrypt the data using X25519 + ChaCha20Poly1305
    let (encrypted_data, ephemeral_public_key) = curve25519_encrypt(data, recipient_public_key)?;
    
    // Then sign the encrypted data using Ed25519
    let signature = ed25519_sign(&encrypted_data, sender_private_key)?;
    
    Ok((encrypted_data, ephemeral_public_key, signature))
}

fn unseal_data(
    sealed_data: &[u8], 
    ephemeral_public_key: &str, 
    signature: &[u8], 
    recipient_private_key: &str, 
    sender_public_key: &str
) -> Result<Vec<u8>> {
    // First verify the signature
    let is_valid = ed25519_verify(sealed_data, signature, sender_public_key)?;
    if !is_valid {
        return Err(anyhow::anyhow!("Invalid signature"));
    }
    
    // Then decrypt the data
    let plaintext = curve25519_decrypt(sealed_data, ephemeral_public_key, recipient_private_key)?;
    
    Ok(plaintext)
}

fn ed25519_sign(data: &[u8], private_key: &str) -> Result<Vec<u8>> {
    let private_key_bytes = base64::decode(private_key)?;
    if private_key_bytes.len() != 32 {
        return Err(anyhow::anyhow!("Invalid private key length"));
    }
    
    let secret_key = Ed25519SecretKey::from_bytes(&private_key_bytes)?;
    let public_key = Ed25519PublicKey::from(&secret_key);
    let keypair = Ed25519Keypair { secret: secret_key, public: public_key };
    
    let signature = keypair.sign(data);
    Ok(signature.to_bytes().to_vec())
}

fn ed25519_verify(data: &[u8], signature: &[u8], public_key: &str) -> Result<bool> {
    let public_key_bytes = base64::decode(public_key)?;
    if public_key_bytes.len() != 32 {
        return Err(anyhow::anyhow!("Invalid public key length"));
    }
    
    if signature.len() != 64 {
        return Err(anyhow::anyhow!("Invalid signature length"));
    }
    
    let public_key = Ed25519PublicKey::from_bytes(&public_key_bytes)?;
    let signature = Signature::from_bytes(signature)?;
    
    match public_key.verify(data, &signature) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}