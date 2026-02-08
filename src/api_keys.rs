//! API Key Management for AEON Engine
//!
//! Provides secure API key generation, validation, and storage.
//! Keys are stored as SHA-256 hashes in ~/.aeon/api_keys.json

use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// API Key entry stored in ~/.aeon/api_keys.json
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKey {
    /// Unique identifier
    pub id: String,
    /// Human-readable name (e.g., "production-agent")
    pub name: String,
    /// SHA-256 hash of the full key (we never store plaintext)
    pub key_hash: String,
    /// First 8 chars of the key for identification (e.g., "aeon_live_7f3a2b8c")
    pub prefix: String,
    /// When the key was created
    pub created_at: DateTime<Utc>,
    /// Optional expiration date
    pub expires_at: Option<DateTime<Utc>>,
    /// Whether the key has been revoked
    pub revoked: bool,
    /// HMAC-SHA256 signing key (hex-encoded, 256-bit) - optional
    #[serde(default)]
    pub signing_key: Option<String>,
}

/// API Key Store - manages keys in ~/.aeon/api_keys.json
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ApiKeyStore {
    pub keys: HashMap<String, ApiKey>,
}

impl ApiKeyStore {
    /// Get the path to the API keys file
    fn get_store_path() -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let aeon_dir = PathBuf::from(home).join(".aeon");
        
        // Ensure directory exists
        if !aeon_dir.exists() {
            let _ = fs::create_dir_all(&aeon_dir);
        }
        
        aeon_dir.join("api_keys.json")
    }

    /// Load the API key store from disk
    pub fn load() -> Self {
        let path = Self::get_store_path();
        
        if path.exists() {
            match fs::read_to_string(&path) {
                Ok(content) => {
                    serde_json::from_str(&content).unwrap_or_default()
                }
                Err(_) => Self::default(),
            }
        } else {
            Self::default()
        }
    }

    /// Save the API key store to disk
    pub fn save(&self) -> Result<(), String> {
        let path = Self::get_store_path();
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize: {}", e))?;
        
        fs::write(&path, json)
            .map_err(|e| format!("Failed to write {}: {}", path.display(), e))?;
        
        // Set permissions to 0600 on Unix (owner read/write only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path)
                .map_err(|e| format!("Failed to get metadata: {}", e))?
                .permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&path, perms)
                .map_err(|e| format!("Failed to set permissions: {}", e))?;
        }
        
        Ok(())
    }

    /// Generate a new API key
    /// Returns the plaintext key (shown once) and stores the hash
    pub fn generate(&mut self, name: &str, expires_days: Option<u64>) -> Result<String, String> {
        // Check for duplicate names
        if self.keys.values().any(|k| k.name == name && !k.revoked) {
            return Err(format!("Key with name '{}' already exists", name));
        }

        // Generate random key: aeon_live_<32 hex chars>
        let mut rng = rand::thread_rng();
        let random_bytes: [u8; 16] = rng.gen();
        let hex_part = hex::encode(random_bytes);
        let full_key = format!("aeon_live_{}", hex_part);
        
        // Create prefix for identification (first 16 chars of full key)
        let prefix = full_key.chars().take(20).collect::<String>();
        
        // Hash the full key for storage
        let mut hasher = Sha256::new();
        hasher.update(full_key.as_bytes());
        let key_hash = hex::encode(hasher.finalize());
        
        // Generate unique ID
        let id = uuid::Uuid::new_v4().to_string();
        
        // Generate signing key (256-bit HMAC key)
        let signing_key_bytes: [u8; 32] = rng.gen();
        let signing_key = hex::encode(signing_key_bytes);
        
        // Calculate expiration
        let expires_at = expires_days.map(|days| {
            Utc::now() + Duration::days(days as i64)
        });

        let api_key = ApiKey {
            id: id.clone(),
            name: name.to_string(),
            key_hash,
            prefix,
            created_at: Utc::now(),
            expires_at,
            revoked: false,
            signing_key: Some(signing_key.clone()),
        };

        self.keys.insert(id, api_key);
        self.save()?;

        // Return both API key and signing key
        Ok(format!("{}|{}", full_key, signing_key))
    }

    /// Validate an API key
    /// Returns the key info if valid, None if invalid/expired/revoked
    pub fn validate(&self, key: &str) -> Option<&ApiKey> {
        // Hash the provided key
        let mut hasher = Sha256::new();
        hasher.update(key.as_bytes());
        let key_hash = hex::encode(hasher.finalize());

        // Find matching key using constant-time comparison
        self.keys.values().find(|k| {
            let matches = k.key_hash.as_bytes().ct_eq(key_hash.as_bytes()).unwrap_u8() == 1;
            matches
                && !k.revoked 
                && k.expires_at.map_or(true, |exp| exp > Utc::now())
        })
    }

    /// Revoke an API key by prefix
    pub fn revoke(&mut self, prefix: &str) -> Result<String, String> {
        let key_id = self.keys.values()
            .find(|k| k.prefix.starts_with(prefix) && !k.revoked)
            .map(|k| k.id.clone());

        match key_id {
            Some(id) => {
                // First, get the name and mark as revoked
                let key_name = if let Some(key) = self.keys.get_mut(&id) {
                    key.revoked = true;
                    key.name.clone()
                } else {
                    return Err("Key not found".to_string());
                };
                
                // Now save (no longer borrowing self.keys mutably)
                self.save()?;
                Ok(format!("Revoked key '{}'", key_name))
            }
            None => Err(format!("No active key found with prefix '{}'", prefix)),
        }
    }

    /// List all API keys (without revealing the actual keys)
    pub fn list(&self) -> Vec<&ApiKey> {
        let mut keys: Vec<&ApiKey> = self.keys.values().collect();
        keys.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        keys
    }

    /// Check if authentication is required (any keys exist)
    pub fn auth_required(&self) -> bool {
        self.keys.values().any(|k| !k.revoked)
    }

    /// Get signing key for an API key (after validation)
    pub fn get_signing_key(&self, api_key: &str) -> Option<String> {
        // Hash the provided key
        let mut hasher = Sha256::new();
        hasher.update(api_key.as_bytes());
        let key_hash = hex::encode(hasher.finalize());

        // Find matching key and return its signing key
        self.keys.values()
            .find(|k| k.key_hash == key_hash && !k.revoked)
            .and_then(|k| k.signing_key.clone())
    }

    /// Verify an HMAC-SHA256 signature
    /// Returns true if the signature is valid and not expired
    pub fn verify_signature(
        signing_key: &str,
        message: &str,
        timestamp: &str,
        nonce: &str,
        signature: &str,
        max_age_ms: u64,
    ) -> Result<bool, String> {
        // Parse timestamp
        let ts: u64 = timestamp.parse()
            .map_err(|_| "Invalid timestamp format".to_string())?;
        
        // Check if signature is expired
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "System time error".to_string())?
            .as_millis() as u64;
        
        if now.saturating_sub(ts) > max_age_ms {
            return Ok(false); // Signature expired
        }
        
        // Reconstruct payload: timestamp:nonce:message
        let payload = format!("{}:{}:{}", timestamp, nonce, message);
        
        // Compute HMAC-SHA256
        let mut mac = HmacSha256::new_from_slice(signing_key.as_bytes())
            .map_err(|_| "Invalid signing key".to_string())?;
        mac.update(payload.as_bytes());
        let expected = hex::encode(mac.finalize().into_bytes());

        // Debug logging for signature verification
        let key_prefix = if signing_key.len() > 8 { &signing_key[..8] } else { signing_key };
        println!("   🔍 [SIGNATURE DEBUG]");
        if payload.len() > 160 {
            println!("      - Payload: \"{}...\"", &payload[..160]);
        } else {
            println!("      - Payload: \"{}\"", payload);
        }
        println!("      - Key Prefix: {}...", key_prefix);
        println!("      - Expected: {}", expected);
        println!("      - Provided: {}", signature);
        
        // Constant-time comparison
        Ok(signature.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_validate() {
        let mut store = ApiKeyStore::default();
        
        let key = store.generate("test-agent", None).unwrap();
        assert!(key.starts_with("aeon_live_"));
        assert_eq!(key.len(), 42); // "aeon_live_" (10) + 32 hex chars
        
        let validated = store.validate(&key);
        assert!(validated.is_some());
        assert_eq!(validated.unwrap().name, "test-agent");
        
        // Invalid key should fail
        assert!(store.validate("aeon_live_invalid").is_none());
    }

    #[test]
    fn test_revoke() {
        let mut store = ApiKeyStore::default();
        
        let key = store.generate("revoke-test", None).unwrap();
        assert!(store.validate(&key).is_some());
        
        let prefix = &key[..20];
        store.revoke(prefix).unwrap();
        
        assert!(store.validate(&key).is_none());
    }
}
