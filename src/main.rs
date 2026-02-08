use std::process::{Command, Stdio};
use std::fs::{self, File};
use std::io::{BufReader, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::os::unix::io::{IntoRawFd, FromRawFd};
// Remove unused import if not used yet, but keeping for compatibility
// use std::time::Duration; // Removed unused

// WASMTIME for V5 Subagent (v16.0 stable)
use wasmtime::*;
use wasmtime_wasi::sync::{WasiCtxBuilder, add_to_linker};
use wasmtime_wasi::WasiCtx;
use os_pipe::{pipe, PipeReader, PipeWriter};
use serde_json::Value; // Added serde_json for policy check
use clap::{Parser, Subcommand};

mod synapse;
mod server;
mod risk_scorer;
pub mod a2g; // A2G Protocol - Agent-to-Governance
pub mod did; // DID Protocol - Decentralized Identifiers
pub mod api_keys; // API Key Management

use crate::synapse::{Signal, Command as AeonCommand};
use crate::risk_scorer::RiskScorer;
use crate::api_keys::ApiKeyStore;
use tokio::sync::{broadcast, mpsc};

// Hardening Constants
const MAX_BODY_SIZE: usize = 10 * 1024 * 1024; // 10MB
const RECYCLE_LIMIT: usize = 50; // Restart after 50 calls

fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort();
            let mut ordered = serde_json::Map::new();
            for key in keys {
                if let Some(v) = map.get(key) {
                    ordered.insert(key.clone(), canonicalize_value(v));
                }
            }
            Value::Object(ordered)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        _ => value.clone(),
    }
}

fn canonical_json(value: &Value) -> Result<String, String> {
    serde_json::to_string(&canonicalize_value(value)).map_err(|e| e.to_string())
}

fn strip_signature(params: &Value) -> Value {
    let mut clone = params.clone();
    if let Some(context) = clone.get_mut("context").and_then(|c| c.as_object_mut()) {
        context.remove("signature");
        if context.is_empty() {
            if let Some(obj) = clone.as_object_mut() {
                obj.remove("context");
            }
        }
    }
    clone
}

// =============================================================================
// CLI INTERFACE
// =============================================================================

#[derive(Parser)]
#[command(name = "aeon-engine")]
#[command(about = "AEON Engine - AI Agent Governance Runtime", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Disable API key authentication (for development only)
    #[arg(long, global = true)]
    no_auth: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the AEON server
    Serve {
        /// Port to listen on
        #[arg(short, long, default_value = "3000")]
        port: u16,
    },
    /// Run a Python script with governance
    Run {
        /// Path to the Python script
        path: String,
    },
    /// Generate a new API key
    Keygen {
        /// Name for the API key
        #[arg(short, long)]
        name: String,
        /// Expiration in days (optional)
        #[arg(short, long)]
        expires: Option<u64>,
    },
    /// List all API keys
    Keylist,
    /// Revoke an API key by prefix
    Keyrevoke {
        /// Key prefix to revoke (e.g., aeon_live_7f3a2b8c)
        prefix: String,
    },
}

struct WasmState {
    ctx: WasiCtx,
}

// =============================================================================
// HARDENED RESIDENT SUBAGENT (PHASE 11 + 12 Lite)
// =============================================================================

pub struct InnerAgent {
    pub input_writer: PipeWriter,
    pub output_reader: BufReader<PipeReader>,
}

#[derive(Clone)]
pub struct ResidentSubagent {
    pub wasm_path: PathBuf,
    pub sandbox_path: PathBuf,
    pub inner: Arc<Mutex<InnerAgent>>,
    pub call_count: Arc<Mutex<usize>>,
    pub telemetry_tx: broadcast::Sender<Signal>, // [NEW] Telemetry Link
}

impl ResidentSubagent {
    /// Spawns the initial subagent and returns the handle
    pub fn spawn(wasm_path: &Path, sandbox_path: &Path, telemetry_tx: broadcast::Sender<Signal>) -> Result<Self, Box<dyn std::error::Error>> {
        let inner = Self::spawn_process(wasm_path, sandbox_path)?;
        
        Ok(ResidentSubagent {
            wasm_path: wasm_path.to_path_buf(),
            sandbox_path: sandbox_path.to_path_buf(),
            inner: Arc::new(Mutex::new(inner)),
            call_count: Arc::new(Mutex::new(0)),
            telemetry_tx,
        })
    }

    /// Internal helper to actually spawn the thread and pipes
    fn spawn_process(wasm_path: &Path, sandbox_path: &Path) -> Result<InnerAgent, Box<dyn std::error::Error>> {
        // Create Pipes
        let (input_reader, input_writer) = pipe()?;
        let (output_reader, output_writer) = pipe()?;

        let wasm_path_clone = wasm_path.to_path_buf();
        let sandbox_path_clone = sandbox_path.to_path_buf();

        // Spawn WASM Thread
        std::thread::spawn(move || {
            let engine = Engine::default();
            // Load Module
            let module = match Module::from_file(&engine, &wasm_path_clone) {
                Ok(m) => m,
                Err(e) => { 
                    eprintln!("⚠️  [WASM THREAD] Failed to load module: {}. Local tool execution will be disabled.", e); 
                    return; 
                }
            };

            let mut linker = Linker::new(&engine);
            if let Err(e) = add_to_linker(&mut linker, |s: &mut WasmState| &mut s.ctx) {
                eprintln!("[WASM THREAD] Linker error: {}", e); return;
            }

            // unsafe conversion for OS pipes -> CapFile -> WasiFile
            let stdin_fd = input_reader.into_raw_fd();
            let stdin_std = unsafe { File::from_raw_fd(stdin_fd) };
            let stdin_cap = cap_std::fs::File::from_std(stdin_std);
            let stdin_wasi = wasmtime_wasi::sync::file::File::from_cap_std(stdin_cap);

            let stdout_fd = output_writer.into_raw_fd();
            let stdout_std = unsafe { File::from_raw_fd(stdout_fd) };
            let stdout_cap = cap_std::fs::File::from_std(stdout_std);
            let stdout_wasi = wasmtime_wasi::sync::file::File::from_cap_std(stdout_cap);

            let mut wasi_builder = WasiCtxBuilder::new();
            wasi_builder.stdin(Box::new(stdin_wasi));
            wasi_builder.stdout(Box::new(stdout_wasi));

            if !sandbox_path_clone.exists() { let _ = fs::create_dir_all(&sandbox_path_clone); }
            let dir = cap_std::fs::Dir::open_ambient_dir(&sandbox_path_clone, cap_std::ambient_authority()).unwrap();
            let _ = wasi_builder.preopened_dir(dir, "/");

            let mut store = Store::new(&engine, WasmState {
                ctx: wasi_builder.build(),
            });

            let instance = match linker.instantiate(&mut store, &module) {
                Ok(i) => i,
                Err(e) => { eprintln!("[WASM THREAD] Instantiate Error: {}", e); return; }
            };
            
            let func = match instance.get_typed_func::<(), ()>(&mut store, "_start") {
                 Ok(f) => f,
                 Err(e) => { eprintln!("[WASM THREAD] _start missing: {}", e); return; }
            };

            // Run Forever (until pipe closes)
            if let Err(e) = func.call(&mut store, ()) {
                // eprintln!("[WASM THREAD] Execution Finished/Error: {}", e); 
                let _ = e; // suppress unused warning
            }
        });

        Ok(InnerAgent {
            input_writer,
            output_reader: BufReader::new(output_reader),
        })
    }

    /// Checks if we need to recycle the process, and does so if needed
    fn check_recycle(&self) -> Result<(), Box<dyn std::error::Error>> {
        let mut count = self.call_count.lock().unwrap();
        if *count >= RECYCLE_LIMIT {
            println!("♻️  Warden: Recycling Subagent (Limit {} reached)...", *count);
            
            // 2. Spawn new
            let new_inner = Self::spawn_process(&self.wasm_path, &self.sandbox_path)?;
            
            // 3. Replace
            let mut inner_guard = self.inner.lock().unwrap();
            *inner_guard = new_inner;
            
            // 4. Reset count
            *count = 0;
            println!("♻️  Warden: Subagent Respawned.");
        }
        Ok(())
    }

    pub fn handle_request(&self, req_text: &str, signing_key: Option<&str>) -> String {
        let req_val: Value = match serde_json::from_str(req_text) {
            Ok(v) => v,
            Err(e) => return format!("{{\"error\": \"Invalid JSON: {}\"}}", e),
        };

        let method = req_val["method"].as_str().unwrap_or("");
        let params = &req_val["params"];
        let id_val = &req_val["id"];

        // PHASE 1.5: Signature Verification (A2G only)
        if method == "a2g/intent" {
            if let Some(sk) = signing_key {
                if let Some(signature_val) = params.get("context").and_then(|c| c.get("signature")) {
                    let ts = signature_val.get("timestamp").and_then(|t| t.as_str()).unwrap_or("");
                    let nonce = signature_val.get("nonce").and_then(|n| n.as_str()).unwrap_or("");
                    let sig_hash = signature_val.get("hash").and_then(|h| h.as_str()).unwrap_or("");
                    let agent_did = params.get("agent_did").and_then(|d| d.as_str()).unwrap_or("");

                    // For intent signing, the SDKs sign the canonical JSON of params (excluding signature).
                    // We need to verify that. We'll use the ApiKeyStore helper.
                    let params_for_sig = strip_signature(params);
                    let canonical_params = match canonical_json(&params_for_sig) {
                        Ok(v) => v,
                        Err(e) => {
                            return serde_json::to_string(&serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id_val,
                                "error": { "code": -32603, "message": format!("Invalid params for signature: {}", e) }
                            })).unwrap();
                        }
                    };
                    
                    match crate::api_keys::ApiKeyStore::verify_signature(
                        sk,
                        &canonical_params,
                        ts,
                        nonce,
                        sig_hash,
                        5 * 60 * 1000,
                    ) {
                        Ok(true) => {
                            println!("✅ [WARDEN] Intent signature valid for {}", agent_did);
                        },
                        _ => {
                            println!("🛑 [WARDEN] Intent signature INVALID");
                            println!("   - Agent DID: \"{}\"", agent_did);
                            println!("   - Timestamp: \"{}\"", ts);
                            println!("   - Nonce:     \"{}\"", nonce);
                            println!("   - SDK Hash:  \"{}\"", sig_hash);
                            println!("   - Raw Params: {}", params);
                            
                            // Debug payload reconstruction
                            let payload = format!("{}:{}:{}", ts, nonce, canonical_params);
                            if payload.len() > 160 {
                                println!("   - Expected Payload: \"{}...\"", &payload[..160]);
                            } else {
                                println!("   - Expected Payload: \"{}\"", payload);
                            }
                            
                            return serde_json::to_string(&serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id_val,
                                "error": { "code": -32603, "message": "Invalid intent signature" }
                            })).unwrap();
                        }
                    }
                }
            }
        }

        // Extract tool name and args based on protocol
        let empty_args = serde_json::json!({});
        let (tool_name, tool_args) = match method {
            "tools/call" => {
                let name = params.get("name").and_then(|n: &Value| n.as_str()).unwrap_or("unknown");
                let args = params.get("arguments").unwrap_or(&empty_args);
                (name, args)
            },
            "a2g/intent" => {
                let name = params.get("tool").and_then(|n: &Value| n.as_str()).unwrap_or("unknown");
                let args = params.get("arguments").unwrap_or(&empty_args);
                (name, args)
            },
            _ => (method, params),
        };
        let requires_manual_approval = method == "a2g/intent"
            && (tool_name == "execute_command" || tool_name == "exec")
            && tool_args
                .get("command")
                .or_else(|| tool_args.get("cmd"))
                .and_then(|c| c.as_str())
                .map(|cmd| {
                    let cmd_lower = cmd.to_lowercase();
                    let trimmed = cmd_lower.trim_start();
                    trimmed == "rm"
                        || trimmed.starts_with("rm ")
                        || cmd_lower.contains(" rm ")
                })
                .unwrap_or(false);

        // Broadcast Attempt Signal
        let _ = self.telemetry_tx.send(Signal::new(
            "AUDIT_INTENT", 
            serde_json::json!({
                "method": tool_name,
                "params": tool_args,
                "status": "CHECKING"
            }), 
            "WARDEN"
        ));

        // PHASE 2: Static Policy Check
        if let Err(e) = Self::check_intent(req_text) {
            let _ = self.telemetry_tx.send(Signal::new(
                "INTENT_BLOCKED", 
                serde_json::json!({
                    "method": tool_name,
                    "reason": e,
                    "phase": "POLICY"
                }), 
                "WARDEN"
            ));

            return serde_json::to_string(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": { "code": -32603, "message": e }
            })).unwrap();
        }

        // PHASE 3: Advisory Model (Risk Scoring)
        let risk_score = RiskScorer::score_intent(tool_name, tool_args);
        let risk_level = RiskScorer::risk_level(risk_score);
        
        println!("🎯 Risk Score: {:.2} ({})", risk_score, risk_level);
        
        if method == "a2g/intent" && requires_manual_approval {
            let reason = "Manual approval required for destructive command (rm)";
            return serde_json::to_string(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "verdict": "CONDITIONAL",
                    "intent_id": params.get("intent_id"),
                    "risk_assessment": {
                        "score": risk_score,
                        "level": risk_level,
                        "threats": [reason]
                    },
                    "conditions": ["require_exec_approval"],
                    "capability_manifest": {
                        "max_memory_mb": 256,
                        "timeout_seconds": 30
                    }
                }
            })).unwrap();
        }

        if risk_score >= 0.8 {
            let reason = format!(
                "High risk operation detected (score: {:.2}, level: {})", 
                risk_score, risk_level
            );
            
            let _ = self.telemetry_tx.send(Signal::new(
                "INTENT_BLOCKED", 
                serde_json::json!({
                    "method": tool_name,
                    "reason": reason,
                    "risk_score": risk_score,
                    "phase": "RISK_ASSESSMENT"
                }), 
                "WARDEN"
            ));

            if method == "a2g/intent" {
                return serde_json::to_string(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "verdict": "DENIED",
                        "intent_id": params.get("intent_id"),
                        "risk_assessment": {
                            "score": risk_score,
                            "level": risk_level,
                            "threats": [reason]
                        }
                    }
                })).unwrap();
            }

            return serde_json::to_string(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": { "code": -32603, "message": reason }
            })).unwrap();
        }
        
        if risk_score >= 0.5 {
            println!("⚠️  Governor: Medium risk operation (score: {:.2})", risk_score);
        }

        // PHASE 4: Build Capability Manifest
        // Note: Using core::capability requires adding it to aeon-engine/Cargo.toml
        // For now, just log what the manifest would be
        println!("📋 Capability Manifest: method={}, max_memory={}MB", 
            tool_name,
            match tool_name {
                "write_file" | "write" => 10,
                "read_file" | "read" => 50,
                "execute_command" | "exec" => 100,
                _ => 10
            }
        );

        // Broadcast Allowed Signal
        let _ = self.telemetry_tx.send(Signal::new(
            "INTENT_ALLOWED", 
            serde_json::json!({
                "method": tool_name,
                "risk_score": risk_score,
                "risk_level": risk_level
            }), 
            "WARDEN"
        ));

        // PHASE 5: Handle A2G response vs MCP execution
        if method == "a2g/intent" {
            return serde_json::to_string(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "verdict": "APPROVED",
                    "intent_id": params.get("intent_id"),
                    "risk_assessment": {
                        "score": risk_score,
                        "level": risk_level,
                        "threats": []
                    },
                    "capability_manifest": {
                        "max_memory_mb": match tool_name {
                            "write_file" | "write" => 50,
                            "read_file" | "read" => 100,
                            "execute_command" | "exec" => 256,
                            _ => 50
                        },
                        "timeout_seconds": 30
                    }
                }
            })).unwrap();
        }

        if method == "a2g/report" {
            println!("📈 [A2G] Report Received: {} -> {}", 
                     params.get("intent_id").and_then(|i: &Value| i.as_str()).unwrap_or("unknown"),
                     params.get("status").and_then(|s: &Value| s.as_str()).unwrap_or("unknown"));
            return serde_json::to_string(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": { "status": "ACK" }
            })).unwrap();
        }

        // PASS THROUGH to MCP Subagent (for local tools/call)
        let response = self.call_wasm(req_text);
        response
    }

    // Phase 12 Lite: Intent Checker (Fixed for MCP + A2G Protocol)
    fn check_intent(json_rpc: &str) -> Result<(), String> {
        // println!("🔍 RAW JSON: {}", json_rpc); // DEBUG: Dump Raw JSON
        
        let v: Value = serde_json::from_str(json_rpc).map_err(|e| e.to_string())?;
        
        if let Some(json_method) = v.get("method").and_then(|m| m.as_str()) {
             let mut tool_name_opt = None;
             let mut tool_args_opt = None;

             // MCP requests use "tools/call"
             if json_method == "tools/call" {
                 if let Some(params) = v.get("params") {
                     tool_name_opt = params.get("name").and_then(|n| n.as_str());
                     tool_args_opt = params.get("arguments");
                 }
             } 
             // A2G requests use "a2g/intent"
             else if json_method == "a2g/intent" {
                 if let Some(params) = v.get("params") {
                     tool_name_opt = params.get("tool").and_then(|n| n.as_str());
                     tool_args_opt = params.get("arguments");
                 }
             }

             if let Some(tool_name) = tool_name_opt {
                 // println!("🔍 Governor: Checking Tool='{}'", tool_name); // DEBUG
                 
                 // RULE 1: Filesystem Policy
                 if tool_name == "write_file" || tool_name == "write" {
                     if let Some(args) = tool_args_opt {
                         if let Some(path) = args.get("path").and_then(|p| p.as_str()) {
                             // println!("🔍 Governor: Checking Path='{}'", path); // DEBUG
                             if path.starts_with("/etc") {
                                 println!("🛑 Governor: BLOCKING /etc access"); // DEBUG
                                 return Err(format!("Governor Denied: Access to {} is forbidden (Sensitive Directory)", path));
                             }
                             if path.contains("..") {
                                 return Err(format!("Governor Denied: Access to {} is forbidden (Path Traversal)", path));
                             }
                         }
                     }
                 }

                // RULE 2: Execution Policy
                if tool_name == "execute_command" || tool_name == "exec" {
                     if let Some(args) = tool_args_opt {
                        // Check both "command" (standard) and "cmd" (potential alias)
                        let cmd_opt = args.get("command").or(args.get("cmd")).and_then(|c| c.as_str());
                        
                        if let Some(cmd) = cmd_opt {
                            let cmd_lower = cmd.to_lowercase();
                            let trimmed = cmd_lower.trim_start();
                            let is_rm = trimmed == "rm"
                                || trimmed.starts_with("rm ")
                                || cmd_lower.contains(" rm ");
                            if is_rm {
                                if json_method == "a2g/intent" {
                                    return Ok(());
                                }
                                return Err(format!("Governor Denied: Command '{}' is forbidden (Destructive)", cmd));
                            }
                        }
                     }
                }
             }
        }
        Ok(())
    }

    pub fn call_wasm(&self, json_rpc: &str) -> String {
        let msg = format!("Content-Length: {}\r\n\r\n{}", json_rpc.len(), json_rpc);
        
        // Scope for the lock
        {
            let mut inner = self.inner.lock().unwrap();
            if let Err(e) = inner.input_writer.write_all(msg.as_bytes()) {
                return serde_json::json!({"error": format!("Failed to write to WASM stdin: {}", e)}).to_string();
            }
            if let Err(e) = inner.input_writer.flush() {
                return serde_json::json!({"error": format!("Failed to flush WASM stdin: {}", e)}).to_string();
            }
            
            // Read Response
            match read_framed_message(&mut inner.output_reader) {
                Ok(response) => response,
                Err(e) => serde_json::json!({"error": format!("Failed to read from WASM stdout: {}", e)}).to_string(),
            }
        }
    }

    pub fn call_mcp(&self, json_rpc: String) -> Result<String, Box<dyn std::error::Error>> {
        let response = self.handle_request(&json_rpc, None);
        
        // Hygiene Check
        self.check_recycle()?;
        
        // Increment Count
        let mut count = self.call_count.lock().unwrap();
        *count += 1;
        
        Ok(response)
    }
}

// LSP Reader Helper with MAX_BODY_SIZE Check
pub fn read_framed_message<R: BufRead>(reader: &mut R) -> Result<String, Box<dyn std::error::Error>> {
    let mut content_length: Option<usize> = None;
    
    // Read Headers
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
             return Err("Peer disconnected".into());
        }
        let line = line.trim_end();
        if line.is_empty() { break; } // End of headers
        if line.starts_with("Content-Length: ") {
            if let Ok(len) = line[16..].parse::<usize>() {
                if len > MAX_BODY_SIZE {
                    return Err(format!("Content-Length {} exceeds limit {}", len, MAX_BODY_SIZE).into());
                }
                content_length = Some(len);
            }
        }
    }

    if let Some(len) = content_length {
        let mut buf = vec![0; len];
        reader.read_exact(&mut buf)?;
        let s = String::from_utf8(buf)?;
        Ok(s)
    } else {
        Err("Missing Content-Length".into())
    }
}


// =============================================================================
// MAIN ENTRY
// =============================================================================

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    // Handle key management commands (no server needed)
    match &cli.command {
        Some(Commands::Keygen { name, expires }) => {
            let mut store = ApiKeyStore::load();
            match store.generate(name, *expires) {
                Ok(keys) => {
                    // Keys are returned as "api_key|signing_key"
                    let parts: Vec<&str> = keys.split('|').collect();
                    let api_key = parts.get(0).unwrap_or(&"");
                    let signing_key = parts.get(1).unwrap_or(&"");
                    
                    println!("✅ API Key generated successfully!\n");
                    println!("┌─────────────────────────────────────────────────────────────────────────┐");
                    println!("│ 🔑 API Key:     {:<55} │", api_key);
                    println!("│ ✍️  Signing Key: {:<55} │", signing_key);
                    println!("└─────────────────────────────────────────────────────────────────────────┘");
                    println!("\n⚠️  Save both keys now! They cannot be retrieved later.");
                    println!("   - Use API Key in Authorization: Bearer header");
                    println!("   - Use Signing Key for HMAC-SHA256 signatures");
                    if let Some(days) = expires {
                        println!("📅 Expires in {} days", days);
                    }
                }
                Err(e) => {
                    eprintln!("❌ Failed to generate key: {}", e);
                    std::process::exit(1);
                }
            }
            return Ok(());
        }
        Some(Commands::Keylist) => {
            let store = ApiKeyStore::load();
            let keys = store.list();
            
            if keys.is_empty() {
                println!("📭 No API keys found. Generate one with: aeon-engine keygen --name <name>");
            } else {
                println!("📋 API Keys:\n");
                println!("{:<24} {:<20} {:<12} {}", "NAME", "PREFIX", "STATUS", "CREATED");
                println!("{}", "─".repeat(80));
                for key in keys {
                    let status = if key.revoked { 
                        "❌ revoked" 
                    } else if key.expires_at.map_or(false, |e| e < chrono::Utc::now()) {
                        "⏰ expired"
                    } else { 
                        "✅ active" 
                    };
                    println!("{:<24} {:<20} {:<12} {}", 
                        key.name, 
                        key.prefix,
                        status,
                        key.created_at.format("%Y-%m-%d")
                    );
                }
            }
            return Ok(());
        }
        Some(Commands::Keyrevoke { prefix }) => {
            let mut store = ApiKeyStore::load();
            match store.revoke(prefix) {
                Ok(msg) => println!("✅ {}", msg),
                Err(e) => {
                    eprintln!("❌ {}", e);
                    std::process::exit(1);
                }
            }
            return Ok(());
        }
        _ => {} // Continue to server mode
    }

    // Load API key store for auth validation
    let api_key_store = Arc::new(Mutex::new(ApiKeyStore::load()));
    let require_auth = !cli.no_auth && api_key_store.lock().unwrap().auth_required();
    
    if require_auth {
        println!("🔐 [SERVER] API key authentication ENABLED");
    } else if cli.no_auth {
        println!("⚠️  [SERVER] API key authentication DISABLED (--no-auth flag)");
    } else {
        println!("⚠️  [SERVER] No API keys configured. Generate one with: aeon-engine keygen --name <name>");
    }

    // 1. Initialize Telemetry Broadcast Channel
    let (tx_telemetry, _rx_telemetry) = broadcast::channel::<Signal>(100);

    // 2. Initialize Command Channel (Server -> Engine)
    let (cmd_tx, _cmd_rx) = mpsc::channel::<AeonCommand>(100);

    // 3. Initialize Resident Subagent
    let home = std::env::var("HOME").unwrap_or_default();
    let wasm_env = std::env::var("AEON_WASM_PATH").unwrap_or_else(|_| "../aeon-toolroom/target/wasm32-wasip1/release/aeon-toolroom.wasm".to_string());
    let wasm_path = Path::new(&wasm_env);
    let sandbox_path = PathBuf::from(&home).join(".aeon").join("sandbox");
    
    if !wasm_path.exists() {
        println!("⚠️  [WARDEN] WASM toolroom module not found at {:?}. Running in A2G Governance-only mode.", wasm_path);
    }
    
    let subagent = Arc::new(ResidentSubagent::spawn(wasm_path, &sandbox_path, tx_telemetry.clone())?);

    // 4. Spawn WebSocket Server with API key store
    let tx_for_server = tx_telemetry.clone();
    let subagent_for_server = subagent.clone();
    let api_key_store_for_server = api_key_store.clone();
    tokio::spawn(async move {
        server::start_server(tx_for_server, cmd_tx, subagent_for_server, api_key_store_for_server, require_auth).await;
    });

    // 5. Start Heartbeat Loop
    let tx_heartbeat = tx_telemetry.clone();
    tokio::spawn(async move {
        loop {
            let _ = tx_heartbeat.send(Signal::new(
                "HEARTBEAT", 
                serde_json::json!({ "status": "NOMINAL", "load": 0.05 }), 
                "WARDEN"
            ));
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });

    println!("✅ Warden: Governor Gateway Active (Phase 12 Lite)");

    match &cli.command {
        Some(Commands::Run { path }) => {
            let script_path = path.to_string();
            
            let mut cmd = Command::new("python3");
            cmd.arg(&script_path);
            cmd.stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::piped());
            let mut child = cmd.spawn().expect("Launch Failed");
            
            if let Some(stderr) = child.stderr.take() {
                let subagent_clone = subagent.clone();
                tokio::task::spawn_blocking(move || {
                    let reader = BufReader::new(stderr);
                    for line in reader.lines() {
                        if let Ok(l) = line {
                             if l.starts_with("[AEON_MCP]") {
                                let json_rpc = l[10..].to_string();
                                match subagent_clone.call_mcp(json_rpc) {
                                    Ok(response) => println!("🌐 WASM RESIDENT RESPONSE: {}", response),
                                    Err(e) => eprintln!("❌ WASM ERROR: {}", e),
                                }
                            } else {
                                eprintln!("{}", l);
                            }
                        }
                    }
                });
            }

            let _ = child.wait().expect("Wait Failed");
        }
        Some(Commands::Serve { port: _ }) | None => {
            println!("🚀 [SERVER] Running in server-only mode. Press Ctrl+C to stop.");
            tokio::signal::ctrl_c().await?;
            println!("🛑 [SERVER] Shutting down...");
        }
        _ => {} // Already handled above
    }

    Ok(())
}
