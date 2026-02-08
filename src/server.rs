use axum::{
    extract::{ws::{Message, WebSocket, WebSocketUpgrade}, State, Query},
    response::IntoResponse,
    routing::get,
    Router,
    http::{StatusCode, HeaderMap},
};
use tokio::sync::broadcast;
use tokio::sync::mpsc;
use futures::{sink::SinkExt, stream::StreamExt};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tower_http::cors::{Any, CorsLayer};
use crate::synapse::{Signal, Command};
use crate::ResidentSubagent;
use crate::api_keys::ApiKeyStore;
use serde::Deserialize;
use std::collections::HashMap;
use std::time::{Duration as StdDuration, Instant};
use std::net::IpAddr;
use axum::extract::ConnectInfo;
use lru::LruCache;
use std::num::NonZeroUsize;

// Shared state for the server
struct AppState {
    tx: broadcast::Sender<Signal>,
    cmd_tx: mpsc::Sender<Command>,
    subagent: Arc<ResidentSubagent>,
    telemetry_secret: Option<String>,
    api_key_store: Arc<Mutex<ApiKeyStore>>,
    require_auth: bool,
    /// Nonce cache: nonce -> insertion time (LRU)
    nonce_cache: Arc<Mutex<LruCache<String, Instant>>>,
    /// Failed attempts: IP -> (count, first_failure_time)
    failed_attempts: Arc<Mutex<HashMap<IpAddr, (u32, Instant)>>>,
}

const NONCE_CACHE_CAPACITY: usize = 2048;
const NONCE_TTL_SECS: u64 = 300;

#[derive(Deserialize)]
struct TelemetryQuery {
    token: Option<String>,
}

pub async fn start_server(
    tx: broadcast::Sender<Signal>, 
    cmd_tx: mpsc::Sender<Command>,
    subagent: Arc<ResidentSubagent>,
    api_key_store: Arc<Mutex<ApiKeyStore>>,
    require_auth: bool,
) {
    // Read optional secret from environment
    let telemetry_secret = std::env::var("TELEMETRY_SECRET").ok();
    
    if telemetry_secret.is_some() {
        println!("🔐 [SERVER] Telemetry authentication ENABLED");
    } else {
        println!("⚠️  [SERVER] Telemetry authentication DISABLED (set TELEMETRY_SECRET to enable)");
    }

    let app_state = Arc::new(AppState { 
        tx, 
        cmd_tx, 
        subagent, 
        telemetry_secret,
        api_key_store,
        require_auth,
        nonce_cache: Arc::new(Mutex::new(LruCache::new(
            NonZeroUsize::new(NONCE_CACHE_CAPACITY).unwrap(),
        ))),
        failed_attempts: Arc::new(Mutex::new(HashMap::new())),
    });

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let app = Router::new()
        .route("/health", get(health_check))
        .route("/telemetry", get(telemetry_handler))
        .route("/a2g", get(a2g_handler))
        .layer(cors)
        .with_state(app_state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 3000));
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("❌ [SERVER] Failed to bind to port 3000: {}", e);
            eprintln!("💡 TIP: Another process is using port 3000. Run 'lsof -i :3000' to find it, or use a different port.");
            return;
        }
    };
    
    println!("🚀 [SERVER] Telemetry listening on ws://0.0.0.0:3000/telemetry");
    println!("🛡️  [SERVER] A2G Protocol listening on ws://0.0.0.0:3000/a2g");

    if let Err(e) = axum::serve(
        listener, 
        app.into_make_service_with_connect_info::<SocketAddr>()
    ).await {
        eprintln!("❌ [SERVER] Server crash: {}", e);
    }
}

async fn health_check() -> &'static str {
    "OK"
}

async fn telemetry_handler(
    ws: WebSocketUpgrade,
    Query(query): Query<TelemetryQuery>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, StatusCode> {
    // Check authentication if secret is configured
    if let Some(ref expected_secret) = state.telemetry_secret {
        match query.token {
            Some(ref provided) if provided == expected_secret => {
                // Auth passed
            },
            _ => {
                println!("🛑 [SERVER] Unauthorized telemetry connection attempt");
                return Err(StatusCode::UNAUTHORIZED);
            }
        }
    }
    
    Ok(ws.on_upgrade(|socket| handle_socket(socket, state)))
}

async fn handle_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.tx.subscribe();

    println!("🔌 [SERVER] Dashboard Connected");

    // Task to forward broadcast -> ws
    let send_task = tokio::spawn(async move {
        while let Ok(signal) = rx.recv().await {
            if let Ok(json) = serde_json::to_string(&signal) {
                if sender.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
            }
        }
    });

    // Receive commands from ws
    while let Some(Ok(msg)) = receiver.next().await {
        if let Message::Text(text) = msg {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                 if let Some(type_str) = value.get("type").and_then(|s| s.as_str()) {
                     match type_str {
                         "HALT" => {
                             let _ = state.cmd_tx.send(Command::Halt).await;
                         },
                         "SIGNAL" => {
                             let signal = Signal::new(
                                 "USER_INJECTION", 
                                 value.get("payload").cloned().unwrap_or(serde_json::json!({})), 
                                 "DASHBOARD"
                             );
                             let _ = state.cmd_tx.send(Command::Inject(signal)).await;
                         },
                         _ => {}
                     }
                 }
            }
        }
    }

    send_task.abort();
    println!("❌ [SERVER] Dashboard Disconnected");
}

async fn a2g_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, StatusCode> {
    let client_ip = addr.ip();
    
    // Check rate limiting
    {
        let mut attempts = state.failed_attempts.lock().unwrap();
        if let Some((count, first_failure)) = attempts.get(&client_ip) {
            // Block if more than 5 attempts in 1 minute
            if *count >= 5 && first_failure.elapsed() < StdDuration::from_secs(60) {
                println!("🛑 [SERVER] A2G: Rate limit exceeded for {}", client_ip);
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
            // Clear old entries
            if first_failure.elapsed() >= StdDuration::from_secs(60) {
                attempts.remove(&client_ip);
            }
        }
    }

    let mut api_key: Option<String> = None;
    let mut agent_did: Option<String> = None;

    // Validate API key if authentication is required
    if state.require_auth {
        let auth_header = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));

        api_key = match auth_header {
            Some(key) => {
                let store = state.api_key_store.lock().unwrap();
                if store.validate(key).is_none() {
                    println!("🛑 [SERVER] A2G: Invalid API key");
                    let mut attempts = state.failed_attempts.lock().unwrap();
                    let entry = attempts.entry(client_ip).or_insert((0, Instant::now()));
                    entry.0 += 1;
                    return Err(StatusCode::UNAUTHORIZED);
                }
                Some(key.to_string())
            }
            None => {
                println!("🛑 [SERVER] A2G: Missing Authorization header");
                let mut attempts = state.failed_attempts.lock().unwrap();
                let entry = attempts.entry(client_ip).or_insert((0, Instant::now()));
                entry.0 += 1;
                return Err(StatusCode::UNAUTHORIZED);
            }
        };

        // Validate DID signature if present
        let has_signature = headers.get("x-signature").is_some();
        if has_signature {
            let did_str = headers.get("x-agent-did")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            agent_did = Some(did_str.to_string());
            let agent_did_ref = did_str;
            let timestamp = headers.get("x-timestamp")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let nonce = headers.get("x-nonce")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let signature = headers.get("x-signature")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");

            // Get the signing key for this API key
            let store = state.api_key_store.lock().unwrap();
            if let (Some(_ak), Some(signing_key)) = (&api_key, api_key.as_ref().and_then(|ak| store.get_signing_key(ak))) {
                // Verify signature (5 minute expiry)
                match crate::api_keys::ApiKeyStore::verify_signature(
                    &signing_key,
                    agent_did_ref,
                    timestamp,
                    nonce,
                    signature,
                    5 * 60 * 1000, // 5 minutes in ms
                ) {
                    Ok(true) => {
                        // Check nonce for replay
                        let mut cache = state.nonce_cache.lock().unwrap();
                        let now = Instant::now();
                        let ttl = StdDuration::from_secs(NONCE_TTL_SECS);
                        let expired: Vec<String> = cache
                            .iter()
                            .filter_map(|(key, time)| {
                                if now.duration_since(*time) >= ttl {
                                    Some(key.clone())
                                } else {
                                    None
                                }
                            })
                            .collect();
                        for key in expired {
                            cache.pop(&key);
                        }

                        if cache.get(nonce).is_some() {
                            println!("🛑 [SERVER] A2G: Replayed nonce detected: {}", nonce);
                            return Err(StatusCode::UNAUTHORIZED);
                        }
                        cache.put(nonce.to_string(), now);
                        
                        println!("✅ [SERVER] A2G: Valid signature from {}", agent_did_ref);
                    }
                    Ok(false) => {
                        println!("🛑 [SERVER] A2G: Invalid or expired signature");
                        // Track failure for rate limiting
                        let mut attempts = state.failed_attempts.lock().unwrap();
                        let entry = attempts.entry(client_ip).or_insert((0, Instant::now()));
                        entry.0 += 1;
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    Err(e) => {
                        println!("🛑 [SERVER] A2G: Signature verification error: {}", e);
                        let mut attempts = state.failed_attempts.lock().unwrap();
                        let entry = attempts.entry(client_ip).or_insert((0, Instant::now()));
                        entry.0 += 1;
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                }
            } else {
                println!("⚠️  [SERVER] A2G: No signing key configured for this API key");
                // Allow connection but log warning - signing key may not be set
            }
        }
    }


    let state_clone = Arc::clone(&state);
    let ak_clone = api_key.clone();
    let ad_clone = agent_did.clone();

    Ok(ws.on_upgrade(move |socket| handle_a2g_socket(socket, state_clone, ak_clone, ad_clone)))
}

async fn handle_a2g_socket(socket: WebSocket, state: Arc<AppState>, api_key: Option<String>, agent_did: Option<String>) {
    let (mut sender, mut receiver) = socket.split();
    
    println!("🛡️  [SERVER] A2G Client Connected: {:?}", agent_did);

    // Get signing key if available
    let signing_key = if let (Some(state), Some(key)) = (Some(&state), api_key) {
        let store = state.api_key_store.lock().unwrap();
        store.get_signing_key(&key)
    } else {
        None
    };

    while let Some(Ok(msg)) = receiver.next().await {
        if let Message::Text(text) = msg {
            let subagent = state.subagent.clone();
            let sk = signing_key.clone();
            
            // Execute A2G logic in blocking thread since it uses WASM locks
            let response = tokio::task::spawn_blocking(move || {
                subagent.handle_request(&text, sk.as_deref())
            }).await.unwrap_or_else(|e| {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32603, "message": format!("Internal Error: {}", e) }
                }).to_string()
            });

            if sender.send(Message::Text(response.into())).await.is_err() {
                break;
            }
        }
    }

    println!("❌ [SERVER] A2G Client Disconnected");
}
