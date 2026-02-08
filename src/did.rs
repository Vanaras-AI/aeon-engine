use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc};
use uuid::Uuid;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use hex;
use std::fs;
use std::path::{PathBuf};
use subtle::ConstantTimeEq;
use std::collections::BTreeMap;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AeonDIDDocument {
    pub did: String,
    pub name: String,
    pub signing_key: String,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signature {
    pub timestamp: String,
    pub nonce: String,
    pub hash: String,
}

pub struct Signer;

impl Signer {
    pub fn generate_key() -> String {
        let mut key = [0u8; 32];
        rand::Rng::fill(&mut rand::thread_rng(), &mut key);
        hex::encode(key)
    }

    pub fn sign(signing_key: &str, message: &serde_json::Value, timestamp: Option<String>, nonce: Option<String>) -> Result<Signature, Box<dyn std::error::Error>> {
        let timestamp = timestamp.unwrap_or_else(|| Utc::now().timestamp_millis().to_string());
        let nonce = nonce.unwrap_or_else(|| Uuid::new_v4().to_string());

        let message_str = Self::stable_stringify(message)?;
        let payload = format!("{}:{}:{}", timestamp, nonce, message_str);

        let mut mac = HmacSha256::new_from_slice(hex::decode(signing_key)?.as_slice())
            .map_err(|_| "Invalid key length")?;
        mac.update(payload.as_bytes());
        let result = mac.finalize();
        let hash = hex::encode(result.into_bytes());

        Ok(Signature { timestamp, nonce, hash })
    }

    pub fn verify(signing_key: &str, signature: &Signature, message: &serde_json::Value, max_age_ms: u64) -> bool {
        let signed_at = match signature.timestamp.parse::<i64>() {
            Ok(t) => t,
            Err(_) => return false,
        };
        let now = Utc::now().timestamp_millis();

        if (now - signed_at).abs() as u64 > max_age_ms {
            return false;
        }

        let expected_sig = match Self::sign(
            signing_key,
            message,
            Some(signature.timestamp.clone()),
            Some(signature.nonce.clone()),
        ) {
            Ok(s) => s,
            Err(_) => return false,
        };

        let sig_hash_bytes = match hex::decode(&signature.hash) {
            Ok(b) => b,
            Err(_) => return false,
        };
        let expected_hash_bytes = match hex::decode(&expected_sig.hash) {
            Ok(b) => b,
            Err(_) => return false,
        };

        sig_hash_bytes.ct_eq(&expected_hash_bytes).into()
    }

    pub fn hash(signing_key: &str, message: &serde_json::Value) -> Result<String, Box<dyn std::error::Error>> {
        let message_str = Self::stable_stringify(message)?;
        let mut mac = HmacSha256::new_from_slice(hex::decode(signing_key)?.as_slice())
            .map_err(|_| "Invalid key length")?;
        mac.update(message_str.as_bytes());
        let result = mac.finalize();
        Ok(hex::encode(result.into_bytes()))
    }

    fn stable_stringify(message: &serde_json::Value) -> Result<String, Box<dyn std::error::Error>> {
        match message {
            serde_json::Value::Object(_) => {
                // Ensure sorted keys using BTreeMap
                let btree: BTreeMap<String, serde_json::Value> = serde_json::from_value(message.clone())?;
                Ok(serde_json::to_string(&btree)?)
            }
            serde_json::Value::String(s) => Ok(s.clone()),
            _ => Ok(message.to_string()),
        }
    }
}

pub struct AeonDID {
    pub document: AeonDIDDocument,
}

impl AeonDID {
    pub fn create(name: &str, signing_key: Option<String>, metadata: Option<serde_json::Value>) -> Result<Self, Box<dyn std::error::Error>> {
        // Validate name
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
            return Err("Invalid DID name. Use lowercase letters, numbers, and hyphens.".into());
        }

        let signing_key = signing_key.unwrap_or_else(Signer::generate_key);

        let document = AeonDIDDocument {
            did: format!("did:aeon:{}", name),
            name: name.to_string(),
            signing_key,
            created_at: Utc::now(),
            metadata,
        };

        Ok(AeonDID { document })
    }

    pub fn from_document(document: AeonDIDDocument) -> Self {
        AeonDID { document }
    }

    pub fn did(&self) -> &str {
        &self.document.did
    }

    pub fn name(&self) -> &str {
        &self.document.name
    }

    pub fn signing_key(&self) -> &str {
        &self.document.signing_key
    }

    pub fn sign(&self, message: &serde_json::Value) -> Result<Signature, Box<dyn std::error::Error>> {
        Signer::sign(&self.document.signing_key, message, None, None)
    }

    pub fn verify(&self, signature: &Signature, message: &serde_json::Value) -> bool {
        Signer::verify(&self.document.signing_key, signature, message, 5 * 60 * 1000)
    }

    pub fn save(&self) -> Result<(), Box<dyn std::error::Error>> {
        let home = std::env::var("HOME").unwrap_or_default();
        let path = PathBuf::from(home).join(".aeon").join("dids");
        fs::create_dir_all(&path)?;
        let file_path = path.join(format!("{}.json", self.document.name));
        let content = serde_json::to_string_pretty(&self.document)?;
        fs::write(file_path, content)?;
        Ok(())
    }

    pub fn load(name: &str) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        let home = std::env::var("HOME").unwrap_or_default();
        let file_path = PathBuf::from(home).join(".aeon").join("dids").join(format!("{}.json", name));
        if !file_path.exists() {
            return Ok(None);
        }
        let content = fs::read_to_string(file_path)?;
        let document: AeonDIDDocument = serde_json::from_str(&content)?;
        Ok(Some(AeonDID { document }))
    }

    pub fn list() -> Result<Vec<Self>, Box<dyn std::error::Error>> {
        let home = std::env::var("HOME").unwrap_or_default();
        let path = PathBuf::from(home).join(".aeon").join("dids");
        if !path.exists() {
            return Ok(vec![]);
        }
        let mut dids = vec![];
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                let content = fs::read_to_string(path)?;
                let document: AeonDIDDocument = serde_json::from_str(&content)?;
                dids.push(AeonDID { document });
            }
        }
        Ok(dids)
    }

    pub fn delete(name: &str) -> Result<bool, Box<dyn std::error::Error>> {
        let home = std::env::var("HOME").unwrap_or_default();
        let file_path = PathBuf::from(home).join(".aeon").join("dids").join(format!("{}.json", name));
        if file_path.exists() {
            fs::remove_file(file_path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}
