// Copyright (c) 2026 fordes123 and easytier-edge contributors
// Adapted for easytier-cf-relay (EasyTier Secure Mode shared-node identity).
// Licensed under the GNU Lesser General Public License v3.0 (see LICENSE).

//! EasyTier 安全节点连接握手与数据报保护（SharedNode / 共享节点身份）。
//!
//! 本模块移植 `peer_conn.rs` 与 `secure_datagram.rs` 中可在 WebAssembly 运行的部分：
//! Noise XX 握手、分代流量密钥与防重放窗口。与上游 easytier-edge 的差异：
//! - 中继以共享节点（SharedNode）身份出现：msg2 返回 `fg-<client_network>`、
//!   `role_hint = 2`、`secret_proof_32 = None`，不持有、不接收任何网络密钥；
//! - msg3 不验证 HMAC 网络密钥证明，只解析并返回 `secret_digest`，由 JS 侧
//!   按 `ALLOWED_NETWORKS`（网络名 + 摘要）白名单校验；摘要通过前会话只
//!   存在本连接的 pending 副本里，JS 调用 `confirm_authenticated` 后才
//!   晋升进共享会话表并绑定设备公钥，摘要失败直接丢弃、不扰动旧会话；
//! - Join/Sync 复用旧会话的前提是 msg1 声明公钥与已绑定的设备公钥一致；
//!   不一致或无法核对（旧客户端无声明）时改走隔离的新 pending 会话
//!   （新 root、generation 为旧值 +1），msg2 绝不下发旧 root；
//! - 新增 `export_state` / `import_state`，供 Cloudflare WebSocket attachment 做
//!   休眠恢复；`import_state` 恢复后强制发送 epoch + 1、序号清零，杜绝 nonce 复用。
//!
//! WebSocket 句柄由 Workers 运行时持有，因此连接生命周期保留在 JavaScript 层。

use std::{cell::RefCell, collections::HashMap};

use aes_gcm::{
    AeadInPlace as _, Aes128Gcm, Aes256Gcm, KeyInit as _, Nonce,
    aead::generic_array::GenericArray,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac as _};
use prost::Message as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use snow::{Builder, HandshakeState, params::NoiseParams};
use wasm_bindgen::prelude::*;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    packet::{AEAD_TAIL_SIZE, ENCRYPTED_FLAG, HEADER_SIZE, PacketHeader, parse_packet},
    proto::{
        common::Uuid,
        peer_rpc::{
            PeerConnNoiseMsg1Pb, PeerConnNoiseMsg2Pb, PeerConnNoiseMsg3Pb,
            PeerConnSessionActionPb,
        },
    },
};

const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
// 官方 v2.7.2 encrypted-root-v1（peer_conn.rs:69-70）：客户端 msg1 声明静态
// 公钥时，msg2 的 session root 用 Noise N 加密到该公钥下发，不再明文。
const ROOT_FEATURE: &str = "encrypted-root-v1";
const ROOT_PATTERN: &str = "Noise_N_25519_ChaChaPoly_SHA256";
const NOISE_PROLOGUE: &[u8] = b"easytier-peerconn-noise";
const EASYTIER_PROTOCOL_VERSION: u32 = 1;
const SERVER_ENCRYPTION_ALGORITHM: &str = "aes-gcm";
const PACKET_NOISE_MSG1: u8 = 13;
const PACKET_NOISE_MSG2: u8 = 14;
const AEAD_TAG_SIZE: usize = 16;
const AEAD_NONCE_SIZE: usize = 12;
const RX_EPOCH_IDLE_MS: u64 = 30_000;
const ROTATE_AFTER_PACKETS: u64 = 1_000_000;
const ROTATE_AFTER_MS: u64 = 10 * 60 * 1_000;
const MAX_ACCEPTED_RX_EPOCH_AHEAD: u32 = 3;
const DECRYPT_FAIL_THRESHOLD: u32 = 10;
const SYNC_RX_GRACE_AFTER_MS: u64 = 5_000;
const SESSION_IDLE_MS: u64 = 60_000;
const MAX_STORED_SESSIONS: usize = 2_048;
const STATE_VERSION: u32 = 1;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct SessionKey {
    network_name: String,
    peer_id: u32,
    server_peer_id: u32,
    server_public_key: [u8; 32],
}

#[derive(Debug, Clone)]
struct StoredSession {
    root_key: [u8; 32],
    generation: u32,
    send_epoch: u32,
    send_seq: [u64; 2],
    send_epoch_started_ms: u64,
    send_packets_since_epoch: u64,
    rx_slots: [[EpochRxSlot; 2]; 2],
    sync_rx_grace: SyncRxGrace,
    decrypt_fail_count: u32,
    client_algorithm: String,
    remote_public_key: Option<[u8; 32]>,
    last_touch_ms: u64,
}

/// 共享会话表条目：会话本体与附件计数分离。pending 晋升替换会话本体时
/// 旧连接仍挂在同一条目上计数，旧连接释放时照常递减，不会把计数弄丢；
/// 会话本体被替换后旧连接的 persist 由 root/generation 守卫挡住。
struct SessionEntry {
    session: StoredSession,
    attachments: u32,
}

struct SessionSelection {
    action: i32,
    generation: u32,
    root_key_for_peer: Option<[u8; 32]>,
    initial_epoch: u32,
    /// 本连接的 pending 会话副本：摘要校验通过（confirm_authenticated）
    /// 之前不进共享会话表，失败丢弃不留痕迹。
    pending: StoredSession,
}

thread_local! {
    static SESSION_STORE: RefCell<HashMap<SessionKey, SessionEntry>> = RefCell::new(HashMap::new());
}

#[derive(Debug, Clone, Copy, Default)]
struct ReplayWindow256 {
    max_seq: u64,
    bitmap: [u8; 32],
    valid: bool,
}

impl ReplayWindow256 {
    fn clear(&mut self) {
        self.max_seq = 0;
        self.bitmap.fill(0);
        self.valid = false;
    }

    fn test_bit(&self, idx: usize) -> bool {
        let byte = idx / 8;
        let bit = idx % 8;
        (self.bitmap[byte] >> bit) & 1 == 1
    }

    fn set_bit(&mut self, idx: usize) {
        let byte = idx / 8;
        let bit = idx % 8;
        self.bitmap[byte] |= 1_u8 << bit;
    }

    fn shift_right(&mut self, shift: usize) {
        if shift == 0 {
            return;
        }
        if shift >= 256 {
            self.bitmap.fill(0);
            return;
        }

        let byte_shift = shift / 8;
        let bit_shift = shift % 8;
        if byte_shift > 0 {
            for i in (0..self.bitmap.len()).rev() {
                self.bitmap[i] = if i >= byte_shift {
                    self.bitmap[i - byte_shift]
                } else {
                    0
                };
            }
        }
        if bit_shift > 0 {
            let mut carry = 0_u8;
            for byte in &mut self.bitmap {
                let next_carry = *byte >> (8 - bit_shift);
                *byte = (*byte << bit_shift) | carry;
                carry = next_carry;
            }
        }
    }

    fn can_accept(&self, seq: u64) -> bool {
        if !self.valid || seq > self.max_seq {
            return true;
        }
        let delta = (self.max_seq - seq) as usize;
        delta < 256 && !self.test_bit(delta)
    }

    fn accept(&mut self, seq: u64) -> bool {
        if !self.valid {
            self.valid = true;
            self.max_seq = seq;
            self.set_bit(0);
            return true;
        }
        if seq > self.max_seq {
            self.shift_right((seq - self.max_seq) as usize);
            self.max_seq = seq;
            self.set_bit(0);
            return true;
        }

        let delta = (self.max_seq - seq) as usize;
        if delta >= 256 || self.test_bit(delta) {
            return false;
        }
        self.set_bit(delta);
        true
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct EpochRxSlot {
    epoch: u32,
    window: ReplayWindow256,
    last_rx_ms: u64,
    valid: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct SyncRxGrace {
    slots: [[EpochRxSlot; 2]; 2],
    expires_at_ms: u64,
    valid: bool,
}

impl EpochRxSlot {
    fn clear(&mut self) {
        self.epoch = 0;
        self.window.clear();
        self.last_rx_ms = 0;
        self.valid = false;
    }
}

#[derive(Serialize)]
struct Msg1Info {
    peer_id: u32,
    network_name: String,
    client_encryption_algorithm: String,
}

#[derive(Serialize)]
struct AuthInfo {
    peer_id: u32,
    network_name: String,
    remote_public_key_base64: String,
    secret_digest_hex: String,
    auth_level: &'static str,
}

#[derive(Debug, Serialize, Deserialize)]
struct ReplayWindowState {
    max_seq: u64,
    bitmap_hex: String,
    valid: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct EpochRxSlotState {
    epoch: u32,
    window: ReplayWindowState,
    last_rx_ms: u64,
    valid: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct SyncRxGraceState {
    slots: [[EpochRxSlotState; 2]; 2],
    expires_at_ms: u64,
    valid: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct ExportedState {
    version: u32,
    peer_id: u32,
    network_name: String,
    client_algorithm: String,
    root_key_base64: String,
    session_generation: u32,
    send_epoch: u32,
    send_seq: [u64; 2],
    send_epoch_started_ms: u64,
    send_packets_since_epoch: u64,
    rx_slots: [[EpochRxSlotState; 2]; 2],
    sync_rx_grace: SyncRxGraceState,
    decrypt_fail_count: u32,
    remote_public_key_base64: Option<String>,
}

#[wasm_bindgen]
pub struct SecurePeer {
    local_private: [u8; 32],
    local_public: [u8; 32],
    server_peer_id: u32,
    peer_id: Option<u32>,
    network_name: Option<String>,
    client_algorithm: Option<String>,
    a_session_generation: Option<u32>,
    a_conn_id: Option<Uuid>,
    b_conn_id: Option<Uuid>,
    declared_client_key: Option<[u8; 32]>,
    msg1_hash: Vec<u8>,
    handshake: Option<HandshakeState>,
    root_key: Option<[u8; 32]>,
    session_key: Option<SessionKey>,
    session_generation: u32,
    session_attached: bool,
    /// msg2 选出的 pending 会话（未晋升）：摘要校验通过后才进共享表。
    pending_session: Option<StoredSession>,
    /// msg3 已完成且公钥已证明，等待 JS 侧摘要校验后 confirm。
    handshake_complete: bool,
    send_epoch: u32,
    send_seq: [u64; 2],
    send_epoch_started_ms: u64,
    send_packets_since_epoch: u64,
    rx_slots: [[EpochRxSlot; 2]; 2],
    sync_rx_grace: SyncRxGrace,
    decrypt_fail_count: u32,
    remote_public_key: Option<[u8; 32]>,
    authenticated: bool,
}

#[wasm_bindgen]
impl SecurePeer {
    #[wasm_bindgen(constructor)]
    pub fn new(
        local_private_key_base64: &str,
        local_public_key_base64: &str,
        server_peer_id: u32,
    ) -> Result<SecurePeer, JsValue> {
        if server_peer_id == 0 {
            return Err(js_error("server peer id must not be zero"));
        }
        let private = decode_key(local_private_key_base64, "private")?;
        let configured_public = decode_key(local_public_key_base64, "public")?;
        let derived_public = PublicKey::from(&StaticSecret::from(private)).to_bytes();
        if derived_public != configured_public {
            return Err(js_error("local_public_key does not match local_private_key"));
        }

        Ok(Self {
            local_private: private,
            local_public: configured_public,
            server_peer_id,
            peer_id: None,
            network_name: None,
            client_algorithm: None,
            a_session_generation: None,
            a_conn_id: None,
            b_conn_id: None,
            declared_client_key: None,
            msg1_hash: Vec::new(),
            handshake: None,
            root_key: None,
            session_key: None,
            session_generation: 0,
            session_attached: false,
            pending_session: None,
            handshake_complete: false,
            send_epoch: 0,
            send_seq: [0, 0],
            send_epoch_started_ms: now_ms(),
            send_packets_since_epoch: 0,
            rx_slots: [[EpochRxSlot::default(); 2]; 2],
            sync_rx_grace: SyncRxGrace::default(),
            decrypt_fail_count: 0,
            remote_public_key: None,
            authenticated: false,
        })
    }

    /// 解析 EasyTier Noise 消息一并返回连接请求的网络名。
    /// 本节点是共享节点：是否允许该网络由 JS 侧 ALLOWED_NETWORKS 白名单决定。
    pub fn read_msg1(&mut self, packet: &[u8]) -> Result<String, JsValue> {
        if self.handshake.is_some()
            || self.authenticated
            || self.handshake_complete
            || self.pending_session.is_some()
        {
            return Err(js_error("handshake already started"));
        }
        let (header, payload) = split_packet(packet)?;
        if header.packet_type != PACKET_NOISE_MSG1 || header.flags & ENCRYPTED_FLAG != 0 {
            return Err(js_error("secure mode requires an unencrypted NoiseHandshakeMsg1"));
        }
        if header.from_peer_id == 0 || header.from_peer_id == self.server_peer_id {
            return Err(js_error("invalid or conflicting client peer id"));
        }

        let params: NoiseParams = NOISE_PATTERN.parse().map_err(display_error)?;
        let mut handshake = Builder::new(params)
            .prologue(NOISE_PROLOGUE)
            .map_err(display_error)?
            .local_private_key(&self.local_private)
            .map_err(display_error)?
            .build_responder()
            .map_err(display_error)?;
        let mut decoded = vec![0_u8; 4096];
        let decoded_len = handshake
            .read_message(payload, &mut decoded)
            .map_err(display_error)?;
        let message = PeerConnNoiseMsg1Pb::decode(&decoded[..decoded_len]).map_err(display_error)?;
        if message.version != EASYTIER_PROTOCOL_VERSION {
            return Err(js_error("unsupported EasyTier secure handshake version"));
        }
        if message.a_network_name.is_empty() || message.a_network_name.len() > 255 {
            return Err(js_error("invalid network_name"));
        }
        validate_algorithm(&message.client_encryption_algorithm)?;
        // 官方 declared_key() 配对校验：feature 与 client_static_pubkey 必须
        // 同时有或同时无，有则还须带 a_conn_id 且公钥恰好 32 字节。
        let declared = declared_client_key(&message)?;
        // root 加密 prologue 绑定 msg1 后的握手哈希（官方 RootContext）。
        self.msg1_hash = handshake.get_handshake_hash().to_vec();
        self.declared_client_key = declared;

        self.peer_id = Some(header.from_peer_id);
        self.network_name = Some(message.a_network_name.clone());
        self.client_algorithm = Some(message.client_encryption_algorithm.clone());
        self.a_session_generation = message.a_session_generation;
        self.a_conn_id = message.a_conn_id;
        self.handshake = Some(handshake);

        serde_json::to_string(&Msg1Info {
            peer_id: header.from_peer_id,
            network_name: message.a_network_name,
            client_encryption_algorithm: message.client_encryption_algorithm,
        })
        .map_err(display_error)
    }

    /// 以共享节点身份生成 Noise 消息二。
    ///
    /// 不接收、不持有网络密钥：b_network_name 按官方服务端规则回
    /// `fg-<client_network_name>`（始终不等于客户端网络名，且不泄露中继真实网络名），
    /// role_hint = 2，secret_proof_32 = None。
    /// `server_network_name` 仅用于强制校验「客户端网络名 != 中继配置网络名」。
    pub fn build_msg2(&mut self, server_network_name: &str) -> Result<Vec<u8>, JsValue> {
        if server_network_name.is_empty() {
            return Err(js_error("relay network name must not be empty"));
        }
        if self.session_key.is_some() {
            return Err(js_error("message 2 was already built"));
        }
        let peer_id = self.peer_id.ok_or_else(|| js_error("message 1 not received"))?;
        let network_name = self
            .network_name
            .clone()
            .ok_or_else(|| js_error("message 1 has no network"))?;
        if network_name == server_network_name {
            return Err(js_error(
                "client network name must differ from relay network name in shared-node mode",
            ));
        }
        let handshake = self
            .handshake
            .as_mut()
            .ok_or_else(|| js_error("message 1 not received"))?;

        let session_key = SessionKey {
            network_name: network_name.clone(),
            peer_id,
            server_peer_id: self.server_peer_id,
            server_public_key: self.local_public,
        };
        let client_algorithm = self
            .client_algorithm
            .as_deref()
            .ok_or_else(|| js_error("message 1 has no encryption algorithm"))?;
        // 只选会话、不提交：Join/Sync 的 epoch 推进与 pending 新会话都先
        // 落在本连接副本里，摘要校验通过后 confirm_authenticated 才晋升；
        // 冒充者声明公钥对不上时拿到的是隔离新 root，旧会话原样不动。
        let session = select_session(
            &session_key,
            self.a_session_generation,
            client_algorithm,
            self.declared_client_key,
        )?;
        let b_conn_id = random_uuid()?;
        // J5：官方 local_features() 恒携带 liveness-echo-v1（peer_conn.rs
        // local_features；peer_conn_liveness.rs FEATURE）。客户端据此启用
        // liveness PROBE/ECHO，不再因空 features 关闭回退。
        let mut features = vec!["liveness-echo-v1".to_owned()];
        let mut message = PeerConnNoiseMsg2Pb {
            b_network_name: format!("fg-{network_name}"),
            role_hint: 2,
            action: session.action,
            b_session_generation: session.generation,
            root_key_32: None,
            encrypted_root_key: None,
            initial_epoch: session.initial_epoch,
            b_conn_id: Some(b_conn_id.clone()),
            a_conn_id_echo: self.a_conn_id.clone(),
            secret_proof_32: None,
            server_encryption_algorithm: SERVER_ENCRYPTION_ALGORITHM.to_string(),
            features: Vec::new(),
        };
        // 官方 v2.7.2：msg1 声明了公钥就回 encrypted-root-v1 并把 root
        // 加密到声明公钥（Join 时 root 为空、feature 照带）；没声明的旧
        // 客户端走明文 root_key_32 且不带 feature。混搭会被客户端拒绝。
        if let Some(client_key) = self.declared_client_key {
            features.push(ROOT_FEATURE.to_owned());
            if let Some(root) = session.root_key_for_peer {
                message.encrypted_root_key = Some(encrypt_root_key(
                    &self.msg1_hash,
                    &network_name,
                    peer_id,
                    self.server_peer_id,
                    &client_key,
                    &message,
                    &root,
                )?);
            }
        } else {
            message.root_key_32 = session.root_key_for_peer.map(|key| key.to_vec());
        }
        message.features = features;
        let mut noise_message = vec![0_u8; 4096];
        let len = handshake
            .write_message(&message.encode_to_vec(), &mut noise_message)
            .map_err(display_error)?;
        noise_message.truncate(len);

        self.root_key = Some(session.pending.root_key);
        self.session_key = Some(session_key);
        self.session_generation = session.generation;
        self.send_epoch = session.pending.send_epoch;
        self.send_seq = session.pending.send_seq;
        self.send_epoch_started_ms = session.pending.send_epoch_started_ms;
        self.send_packets_since_epoch = session.pending.send_packets_since_epoch;
        self.rx_slots = session.pending.rx_slots;
        self.sync_rx_grace = session.pending.sync_rx_grace;
        self.decrypt_fail_count = session.pending.decrypt_fail_count;
        self.remote_public_key = session.pending.remote_public_key;
        self.pending_session = Some(session.pending);
        self.b_conn_id = Some(b_conn_id);

        Ok(wrap_packet(
            self.server_peer_id,
            peer_id,
            PACKET_NOISE_MSG2,
            0,
            &noise_message,
        ))
    }

    /// 完成 Noise XX 交换并返回 msg3 中的 secret_digest（不验证 HMAC 证明）。
    /// 摘要是否正确由 JS 侧按 ALLOWED_NETWORKS 白名单校验。
    pub fn finish_msg3(&mut self, packet: &[u8]) -> Result<String, JsValue> {
        let (header, payload) = split_packet(packet)?;
        let peer_id = self.peer_id.ok_or_else(|| js_error("message 1 not received"))?;
        if header.packet_type != 15
            || header.from_peer_id != peer_id
            || header.to_peer_id != self.server_peer_id
            || header.flags & ENCRYPTED_FLAG != 0
        {
            return Err(js_error("invalid NoiseHandshakeMsg3 envelope"));
        }
        let mut handshake = self
            .handshake
            .take()
            .ok_or_else(|| js_error("message 2 not sent"))?;
        let mut decoded = vec![0_u8; 4096];
        let decoded_len = handshake
            .read_message(payload, &mut decoded)
            .map_err(display_error)?;
        let message = PeerConnNoiseMsg3Pb::decode(&decoded[..decoded_len]).map_err(display_error)?;
        if message.a_conn_id_echo != self.a_conn_id || message.b_conn_id_echo != self.b_conn_id {
            return Err(js_error("Noise connection id echo mismatch"));
        }

        let remote_public = handshake
            .get_remote_static()
            .filter(|key| key.len() == 32)
            .ok_or_else(|| js_error("client Noise static public key is missing"))?;
        let remote_public_key: [u8; 32] = remote_public
            .try_into()
            .map_err(|_| js_error("client Noise static public key must be 32 bytes"))?;
        // 官方校验：msg1 声明公钥必须等于 XX msg3 实际证明的静态公钥。
        if self
            .declared_client_key
            .is_some_and(|key| key != remote_public_key)
        {
            return Err(js_error("noise client key mismatch"));
        }
        if self.pending_session.is_none() || self.session_key.is_none() {
            return Err(js_error("secure session key is missing"));
        }
        // 只记录已证明的公钥，不绑定、不认证：绑定与 pending 晋升必须等
        // JS 侧摘要校验通过后调 confirm_authenticated，错摘要冒充者
        // 不能先占绑定、也不能扰动旧会话。
        self.remote_public_key = Some(remote_public_key);
        self.handshake_complete = true;

        let secret_digest_hex = bytes_to_hex(&message.secret_digest);
        serde_json::to_string(&AuthInfo {
            peer_id,
            network_name: self.network_name.clone().unwrap_or_default(),
            remote_public_key_base64: BASE64_STANDARD.encode(remote_public),
            secret_digest_hex,
            auth_level: "EncryptedUnauthenticated",
        })
        .map_err(display_error)
    }

    /// JS 侧摘要校验（isDigestAllowed）通过后调用：把 pending 会话晋升进
    /// 共享会话表并绑定 msg3 已证明的设备公钥，此后才算 authenticated
    /// （可加解密、可 export_state）。摘要失败时 JS 直接丢弃本连接，
    /// pending 随对象释放，旧会话与绑定原样保留。
    pub fn confirm_authenticated(&mut self) -> Result<(), JsValue> {
        if self.authenticated && self.pending_session.is_none() {
            return Ok(());
        }
        if !self.handshake_complete {
            return Err(js_error("noise handshake is not complete"));
        }
        let key = self
            .session_key
            .clone()
            .ok_or_else(|| js_error("secure session key is missing"))?;
        let remote_public_key = self
            .remote_public_key
            .ok_or_else(|| js_error("client Noise static public key is missing"))?;
        let mut pending = self
            .pending_session
            .take()
            .ok_or_else(|| js_error("pending secure session is missing"))?;
        pending.remote_public_key = Some(remote_public_key);
        pending.last_touch_ms = now_ms();
        SESSION_STORE.with(|store| {
            let mut sessions = store.borrow_mut();
            let attachments = sessions.get(&key).map(|e| e.attachments).unwrap_or(0);
            sessions.insert(
                key,
                SessionEntry {
                    session: pending,
                    attachments: attachments.saturating_add(1),
                },
            );
        });
        self.session_attached = true;
        self.handshake_complete = false;
        self.authenticated = true;
        Ok(())
    }

    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// 使用 EasyTier 分代流量密钥解密节点直达服务器的数据包。
    /// 节点间转发包必须绕过此方法并保持原始密文。
    pub fn decrypt_packet(&mut self, packet: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.ensure_authenticated()?;
        let (header, payload) = split_packet(packet)?;
        let peer_id = self.peer_id.unwrap();
        if header.from_peer_id != peer_id || header.to_peer_id != self.server_peer_id {
            return Err(js_error("packet is not addressed over this direct session"));
        }
        if header.flags & ENCRYPTED_FLAG == 0 {
            return Ok(packet.to_vec());
        }
        let algorithm = self
            .client_algorithm
            .clone()
            .unwrap_or_else(|| "aes-gcm".to_string());
        let direction = direction_index(header.from_peer_id, header.to_peer_id);
        let result = self.decrypt_payload(&algorithm, direction, payload);
        self.persist_session_state();
        let Some(plaintext) = result? else {
            return Ok(Vec::new());
        };
        let mut clear_header = header;
        clear_header.flags &= !ENCRYPTED_FLAG;
        Ok(join_header_payload(clear_header, &plaintext))
    }

    /// 加密服务器发往节点的控制包。Ping、Pong 和 Noise 帧由 JavaScript 直接发送。
    pub fn encrypt_packet(&mut self, packet: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.ensure_authenticated()?;
        let (header, payload) = split_packet(packet)?;
        let peer_id = self.peer_id.unwrap();
        if header.from_peer_id != self.server_peer_id || header.to_peer_id != peer_id {
            return Err(js_error("packet is not addressed over this direct session"));
        }
        if header.flags & ENCRYPTED_FLAG != 0 {
            return Err(js_error("packet is already encrypted"));
        }
        let direction = direction_index(header.from_peer_id, header.to_peer_id);
        let result = self.encrypt_payload(SERVER_ENCRYPTION_ALGORITHM, direction, payload);
        self.persist_session_state();
        let encrypted = result?;
        let mut encrypted_header = header;
        encrypted_header.flags |= ENCRYPTED_FLAG;
        Ok(join_header_payload(encrypted_header, &encrypted))
    }

    /// 导出可放入 WebSocket attachment 的完整会话状态（JSON 字符串）。
    pub fn export_state(&self) -> Result<String, JsValue> {
        self.ensure_authenticated()?;
        let peer_id = self.peer_id.ok_or_else(|| js_error("peer id is missing"))?;
        let network_name = self
            .network_name
            .clone()
            .ok_or_else(|| js_error("network name is missing"))?;
        let client_algorithm = self
            .client_algorithm
            .clone()
            .ok_or_else(|| js_error("client algorithm is missing"))?;
        let root_key = self.root_key.ok_or_else(|| js_error("root key is missing"))?;
        if self.session_key.is_none() {
            return Err(js_error("secure session key is missing"));
        }
        let rx_slots = [
            [encode_slot(&self.rx_slots[0][0]), encode_slot(&self.rx_slots[0][1])],
            [encode_slot(&self.rx_slots[1][0]), encode_slot(&self.rx_slots[1][1])],
        ];
        let grace_slots = [
            [encode_slot(&self.sync_rx_grace.slots[0][0]), encode_slot(&self.sync_rx_grace.slots[0][1])],
            [encode_slot(&self.sync_rx_grace.slots[1][0]), encode_slot(&self.sync_rx_grace.slots[1][1])],
        ];
        let state = ExportedState {
            version: STATE_VERSION,
            peer_id,
            network_name,
            client_algorithm,
            root_key_base64: BASE64_STANDARD.encode(root_key),
            session_generation: self.session_generation,
            send_epoch: self.send_epoch,
            send_seq: self.send_seq,
            send_epoch_started_ms: self.send_epoch_started_ms,
            send_packets_since_epoch: self.send_packets_since_epoch,
            rx_slots,
            sync_rx_grace: SyncRxGraceState {
                slots: grace_slots,
                expires_at_ms: self.sync_rx_grace.expires_at_ms,
                valid: self.sync_rx_grace.valid,
            },
            decrypt_fail_count: self.decrypt_fail_count,
            remote_public_key_base64: self.remote_public_key.map(|key| BASE64_STANDARD.encode(key)),
        };
        serde_json::to_string(&state).map_err(display_error)
    }

    /// 从 attachment 恢复会话状态。
    ///
    /// 安全关键：恢复后第一件事是把发送 epoch +1、两个方向序号清零——
    /// 绝不允许同一 (epoch, seq) 用同一把密钥加密两次（AES-GCM nonce 复用 =
    /// 明文泄露）。客户端最多接受接收 epoch 领先 3，+1 在范围内。
    /// 接收侧防重放窗口原样保留，不放松重放保护。
    pub fn import_state(&mut self, state_json: &str) -> Result<(), JsValue> {
        if self.authenticated || self.handshake.is_some() || self.peer_id.is_some() {
            return Err(js_error("secure peer already initialized"));
        }
        let state: ExportedState = serde_json::from_str(state_json).map_err(display_error)?;
        if state.version != STATE_VERSION {
            return Err(js_error("unsupported secure state version"));
        }
        if state.peer_id == 0 || state.peer_id == self.server_peer_id {
            return Err(js_error("invalid peer id in secure state"));
        }
        if state.network_name.is_empty() {
            return Err(js_error("invalid network name in secure state"));
        }
        validate_algorithm(&state.client_algorithm)?;
        if state.session_generation == 0 {
            return Err(js_error("invalid session generation in secure state"));
        }
        let root_key_bytes = BASE64_STANDARD
            .decode(&state.root_key_base64)
            .map_err(|_| js_error("secure state root_key_base64 is not valid base64"))?;
        let root_key: [u8; 32] = root_key_bytes
            .try_into()
            .map_err(|_| js_error("secure state root key must be 32 bytes"))?;
        let remote_public_key = match state.remote_public_key_base64.as_deref() {
            Some(value) => {
                let bytes = BASE64_STANDARD
                    .decode(value)
                    .map_err(|_| js_error("secure state remote public key is not valid base64"))?;
                let key: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| js_error("secure state remote public key must be 32 bytes"))?;
                Some(key)
            }
            None => None,
        };
        let rx_slots = [
            [decode_slot(&state.rx_slots[0][0])?, decode_slot(&state.rx_slots[0][1])?],
            [decode_slot(&state.rx_slots[1][0])?, decode_slot(&state.rx_slots[1][1])?],
        ];
        let grace_slots = [
            [decode_slot(&state.sync_rx_grace.slots[0][0])?, decode_slot(&state.sync_rx_grace.slots[0][1])?],
            [decode_slot(&state.sync_rx_grace.slots[1][0])?, decode_slot(&state.sync_rx_grace.slots[1][1])?],
        ];
        let next_epoch = state
            .send_epoch
            .checked_add(1)
            .ok_or_else(|| js_error("secure state send epoch exhausted"))?;

        let session_key = SessionKey {
            network_name: state.network_name.clone(),
            peer_id: state.peer_id,
            server_peer_id: self.server_peer_id,
            server_public_key: self.local_public,
        };

        self.peer_id = Some(state.peer_id);
        self.network_name = Some(state.network_name);
        self.client_algorithm = Some(state.client_algorithm);
        self.root_key = Some(root_key);
        self.session_key = Some(session_key.clone());
        self.session_generation = state.session_generation;
        self.send_epoch = next_epoch;
        self.send_seq = [0, 0];
        self.send_epoch_started_ms = now_ms();
        self.send_packets_since_epoch = 0;
        self.rx_slots = rx_slots;
        self.sync_rx_grace = SyncRxGrace {
            slots: grace_slots,
            expires_at_ms: state.sync_rx_grace.expires_at_ms,
            valid: state.sync_rx_grace.valid,
        };
        self.decrypt_fail_count = state.decrypt_fail_count;
        self.remote_public_key = remote_public_key;
        self.authenticated = true;
        self.session_attached = true;
        self.pending_session = None;
        self.handshake_complete = false;
        self.b_conn_id = None;
        self.a_conn_id = None;
        self.handshake = None;

        // 用恢复后的状态覆盖 SESSION_STORE 中的同名会话（若存在）或建立引用，
        // 防止同 isolate 内残留旧计数器导致后续 Join 复用 nonce。
        SESSION_STORE.with(|store| {
            let mut sessions = store.borrow_mut();
            let existing_attachments = sessions.get(&session_key).map(|e| e.attachments).unwrap_or(0);
            let session = StoredSession {
                root_key,
                generation: state.session_generation,
                send_epoch: next_epoch,
                send_seq: [0, 0],
                send_epoch_started_ms: self.send_epoch_started_ms,
                send_packets_since_epoch: 0,
                rx_slots,
                sync_rx_grace: self.sync_rx_grace,
                decrypt_fail_count: state.decrypt_fail_count,
                client_algorithm: self.client_algorithm.clone().unwrap_or_else(|| "aes-gcm".to_string()),
                remote_public_key,
                last_touch_ms: now_ms(),
            };
            sessions.insert(
                session_key,
                SessionEntry {
                    session,
                    attachments: existing_attachments.saturating_add(1),
                },
            );
        });
        Ok(())
    }
}

impl SecurePeer {
    /// 尽力回写 SESSION_STORE（供同 isolate 重连 Join 使用）；会话不存在
    /// 或已被新晋升会话替换（root/generation 对不上）时静默跳过，绝不
    /// 让旧连接把新会话的计数器覆盖回去。
    fn persist_session_state(&self) {
        let Some(key) = self.session_key.as_ref() else {
            return;
        };
        SESSION_STORE.with(|store| {
            let mut sessions = store.borrow_mut();
            if let Some(entry) = sessions.get_mut(key) {
                let session = &mut entry.session;
                if Some(session.root_key) != self.root_key
                    || session.generation != self.session_generation
                {
                    return;
                }
                session.send_epoch = self.send_epoch;
                session.send_seq = self.send_seq;
                session.send_epoch_started_ms = self.send_epoch_started_ms;
                session.send_packets_since_epoch = self.send_packets_since_epoch;
                session.rx_slots = self.rx_slots;
                session.sync_rx_grace = self.sync_rx_grace;
                session.decrypt_fail_count = self.decrypt_fail_count;
                if let Some(remote) = self.remote_public_key {
                    session.remote_public_key = Some(remote);
                }
                session.last_touch_ms = now_ms();
            }
        });
    }

    fn ensure_authenticated(&self) -> Result<(), JsValue> {
        if self.authenticated && self.root_key.is_some() {
            Ok(())
        } else {
            Err(js_error("secure session is not authenticated"))
        }
    }

    fn traffic_key(&self, epoch: u32, direction: usize) -> Result<[u8; 32], JsValue> {
        let root_key = self.root_key.ok_or_else(|| js_error("root key is missing"))?;
        let mut extract = <HmacSha256 as hmac::Mac>::new_from_slice(&[0_u8; 32])
            .map_err(display_error)?;
        extract.update(&root_key);
        let prk = extract.finalize().into_bytes();
        let mut expand = <HmacSha256 as hmac::Mac>::new_from_slice(&prk).map_err(display_error)?;
        expand.update(b"et-traffic");
        expand.update(&epoch.to_be_bytes());
        expand.update(&[direction as u8]);
        expand.update(&[1]);
        let bytes = expand.finalize().into_bytes();
        let mut key = [0_u8; 32];
        key.copy_from_slice(&bytes);
        Ok(key)
    }

    fn encrypt_payload(
        &mut self,
        algorithm: &str,
        direction: usize,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, JsValue> {
        self.maybe_rotate_epoch();
        let epoch = self.send_epoch;
        let sequence = self.send_seq[direction];
        self.send_seq[direction] = sequence
            .checked_add(1)
            .ok_or_else(|| js_error("secure packet sequence exhausted"))?;
        let mut nonce_bytes = [0_u8; AEAD_NONCE_SIZE];
        nonce_bytes[..4].copy_from_slice(&epoch.to_be_bytes());
        nonce_bytes[4..].copy_from_slice(&sequence.to_be_bytes());
        let key = self.traffic_key(epoch, direction)?;
        let (ciphertext, tag) = seal(algorithm, &key, &nonce_bytes, plaintext)?;
        let mut output = ciphertext;
        output.extend_from_slice(&tag);
        output.extend_from_slice(&nonce_bytes);
        Ok(output)
    }

    fn decrypt_payload(
        &mut self,
        algorithm: &str,
        direction: usize,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, JsValue> {
        if payload.len() < AEAD_TAIL_SIZE {
            return Err(js_error("encrypted EasyTier payload is too short"));
        }
        let text_len = payload.len() - AEAD_TAIL_SIZE;
        let tag: [u8; AEAD_TAG_SIZE] = payload[text_len..text_len + AEAD_TAG_SIZE]
            .try_into()
            .map_err(|_| js_error("invalid AEAD tag"))?;
        let nonce: [u8; AEAD_NONCE_SIZE] = payload[text_len + AEAD_TAG_SIZE..]
            .try_into()
            .map_err(|_| js_error("invalid AEAD nonce"))?;
        let epoch = u32::from_be_bytes(nonce[..4].try_into().unwrap());
        let sequence = u64::from_be_bytes(nonce[4..].try_into().unwrap());
        let received_at_ms = now_ms();
        self.evict_old_rx_slots(received_at_ms);
        if !self.precheck_replay(epoch, sequence, direction) {
            return Ok(None);
        }
        let key = self.traffic_key(epoch, direction)?;
        let plaintext = match open(algorithm, &key, &nonce, &payload[..text_len], &tag) {
            Ok(plaintext) => plaintext,
            Err(error) => {
                self.decrypt_fail_count = self.decrypt_fail_count.saturating_add(1);
                if self.decrypt_fail_count >= DECRYPT_FAIL_THRESHOLD {
                    return Err(error);
                }
                return Ok(None);
            }
        };
        self.decrypt_fail_count = 0;
        if !self.commit_replay(epoch, sequence, direction, received_at_ms) {
            return Ok(None);
        }
        Ok(Some(plaintext))
    }

    fn maybe_rotate_epoch(&mut self) {
        let current_ms = now_ms();
        self.send_packets_since_epoch = self.send_packets_since_epoch.saturating_add(1);
        if self.send_packets_since_epoch < ROTATE_AFTER_PACKETS
            && current_ms.saturating_sub(self.send_epoch_started_ms) < ROTATE_AFTER_MS
        {
            return;
        }
        self.send_epoch = self.send_epoch.wrapping_add(1);
        self.send_epoch_started_ms = current_ms;
        self.send_packets_since_epoch = 0;
    }

    fn evict_old_rx_slots(&mut self, current_ms: u64) {
        Self::evict_slots(&mut self.rx_slots, current_ms);
        if self.sync_rx_grace.valid && current_ms >= self.sync_rx_grace.expires_at_ms {
            self.sync_rx_grace = SyncRxGrace::default();
        } else if self.sync_rx_grace.valid {
            Self::evict_slots(&mut self.sync_rx_grace.slots, current_ms);
        }
    }

    fn evict_slots(slots: &mut [[EpochRxSlot; 2]; 2], current_ms: u64) {
        for direction_slots in slots {
            for slot in direction_slots {
                if slot.valid
                    && slot.last_rx_ms != 0
                    && current_ms.saturating_sub(slot.last_rx_ms) > RX_EPOCH_IDLE_MS
                {
                    slot.clear();
                }
            }
        }
    }

    fn precheck_replay(&self, epoch: u32, sequence: u64, direction: usize) -> bool {
        if self.sync_rx_grace.valid {
            for slot in &self.sync_rx_grace.slots[direction] {
                if slot.valid && slot.epoch == epoch {
                    return slot.window.can_accept(sequence);
                }
            }
        }
        let slots = &self.rx_slots[direction];
        if !slots[0].valid {
            return true;
        }
        if slots[0].epoch == epoch {
            return slots[0].window.can_accept(sequence);
        }
        if slots[1].valid && slots[1].epoch == epoch {
            return slots[1].window.can_accept(sequence);
        }
        if epoch > slots[0].epoch {
            let mut baseline_epoch = self.send_epoch.max(slots[0].epoch);
            if slots[1].valid {
                baseline_epoch = baseline_epoch.max(slots[1].epoch);
            }
            return epoch <= baseline_epoch.saturating_add(MAX_ACCEPTED_RX_EPOCH_AHEAD);
        }
        false
    }

    fn commit_replay(
        &mut self,
        epoch: u32,
        sequence: u64,
        direction: usize,
        received_at_ms: u64,
    ) -> bool {
        if self.sync_rx_grace.valid {
            for slot in &mut self.sync_rx_grace.slots[direction] {
                if slot.valid && slot.epoch == epoch {
                    slot.last_rx_ms = received_at_ms;
                    return slot.window.accept(sequence);
                }
            }
        }
        let slots = &mut self.rx_slots[direction];
        if !slots[0].valid {
            slots[0] = EpochRxSlot {
                epoch,
                window: ReplayWindow256::default(),
                last_rx_ms: received_at_ms,
                valid: true,
            };
        }
        if slots[0].epoch == epoch {
            slots[0].last_rx_ms = received_at_ms;
            return slots[0].window.accept(sequence);
        }
        if slots[1].valid && slots[1].epoch == epoch {
            slots[1].last_rx_ms = received_at_ms;
            return slots[1].window.accept(sequence);
        }
        if epoch > slots[0].epoch {
            slots[1] = slots[0];
            slots[0] = EpochRxSlot {
                epoch,
                window: ReplayWindow256::default(),
                last_rx_ms: received_at_ms,
                valid: true,
            };
            return slots[0].window.accept(sequence);
        }
        false
    }
}

impl Drop for SecurePeer {
    fn drop(&mut self) {
        if !self.session_attached {
            return;
        }
        let Some(key) = self.session_key.as_ref() else {
            return;
        };
        SESSION_STORE.with(|store| {
            if let Some(entry) = store.borrow_mut().get_mut(key) {
                entry.attachments = entry.attachments.saturating_sub(1);
                entry.session.last_touch_ms = now_ms();
            }
        });
    }
}

fn encode_slot(slot: &EpochRxSlot) -> EpochRxSlotState {
    EpochRxSlotState {
        epoch: slot.epoch,
        window: ReplayWindowState {
            max_seq: slot.window.max_seq,
            bitmap_hex: bytes_to_hex(&slot.window.bitmap),
            valid: slot.window.valid,
        },
        last_rx_ms: slot.last_rx_ms,
        valid: slot.valid,
    }
}

fn decode_slot(slot: &EpochRxSlotState) -> Result<EpochRxSlot, JsValue> {
    let bitmap = hex_to_bytes(&slot.window.bitmap_hex)?;
    if bitmap.len() != 32 {
        return Err(js_error("secure state replay bitmap must be 32 bytes"));
    }
    let mut bitmap_arr = [0_u8; 32];
    bitmap_arr.copy_from_slice(&bitmap);
    Ok(EpochRxSlot {
        epoch: slot.epoch,
        window: ReplayWindow256 {
            max_seq: slot.window.max_seq,
            bitmap: bitmap_arr,
            valid: slot.window.valid,
        },
        last_rx_ms: slot.last_rx_ms,
        valid: slot.valid,
    })
}

fn now_ms() -> u64 {
    js_sys::Date::now() as u64
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, JsValue> {
    if hex.len() % 2 != 0 {
        return Err(js_error("invalid hex string"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, JsValue> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(js_error("invalid hex character in secure state")),
    }
}

fn seal(
    algorithm: &str,
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), JsValue> {
    let mut output = plaintext.to_vec();
    let nonce = Nonce::from_slice(nonce);
    let tag = match normalized_algorithm(algorithm)? {
        "aes-gcm" => Aes128Gcm::new(GenericArray::from_slice(&key[..16]))
            .encrypt_in_place_detached(nonce, &[], &mut output)
            .map_err(|_| js_error("AES-128-GCM encryption failed"))?,
        "aes-256-gcm" => Aes256Gcm::new(GenericArray::from_slice(key))
            .encrypt_in_place_detached(nonce, &[], &mut output)
            .map_err(|_| js_error("AES-256-GCM encryption failed"))?,
        "chacha20" => ChaCha20Poly1305::new(GenericArray::from_slice(key))
            .encrypt_in_place_detached(nonce, &[], &mut output)
            .map_err(|_| js_error("ChaCha20-Poly1305 encryption failed"))?,
        _ => unreachable!(),
    };
    Ok((output, tag.into()))
}

fn open(
    algorithm: &str,
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, JsValue> {
    let mut output = ciphertext.to_vec();
    let nonce = Nonce::from_slice(nonce);
    let tag = GenericArray::from_slice(tag);
    let result = match normalized_algorithm(algorithm)? {
        "aes-gcm" => Aes128Gcm::new(GenericArray::from_slice(&key[..16]))
            .decrypt_in_place_detached(nonce, &[], &mut output, tag),
        "aes-256-gcm" => Aes256Gcm::new(GenericArray::from_slice(key))
            .decrypt_in_place_detached(nonce, &[], &mut output, tag),
        "chacha20" => ChaCha20Poly1305::new(GenericArray::from_slice(key))
            .decrypt_in_place_detached(nonce, &[], &mut output, tag),
        _ => unreachable!(),
    };
    result.map_err(|_| js_error("EasyTier session decryption failed"))?;
    Ok(output)
}

fn normalized_algorithm(value: &str) -> Result<&'static str, JsValue> {
    if value.eq_ignore_ascii_case("aes-gcm") {
        Ok("aes-gcm")
    } else if value.eq_ignore_ascii_case("aes-256-gcm") {
        Ok("aes-256-gcm")
    } else if value.eq_ignore_ascii_case("chacha20")
        || value.eq_ignore_ascii_case("chacha20-poly1305")
    {
        Ok("chacha20")
    } else {
        Err(js_error("unsupported EasyTier encryption algorithm"))
    }
}

fn validate_algorithm(value: &str) -> Result<(), JsValue> {
    normalized_algorithm(value).map(|_| ())
}

fn direction_index(sender: u32, receiver: u32) -> usize {
    usize::from(sender >= receiver)
}

/// 选会话但不提交共享表：返回的 pending 副本由本连接持有，摘要校验
/// 通过后 confirm_authenticated 才晋升。
///
/// 复用规则：已有会话且 msg1 声明公钥与已绑定的设备公钥一致时才
/// Join/Sync（Sync 的 epoch 推进也只落在 pending 副本上，确认前旧
/// 会话原样不动）。声明公钥不一致、缺失（旧客户端）或旧会话尚未绑定
/// 公钥时一律走隔离 pending：新 root、generation 为旧值 +1（仅晋升
/// 时生效，失败尝试不推进）、action=Create，msg2 不下发旧 root。
/// 合法换钥匙靠 msg3 摘要证明身份，晋升时替换绑定。
fn select_session(
    key: &SessionKey,
    a_session_generation: Option<u32>,
    client_algorithm: &str,
    declared_client_key: Option<[u8; 32]>,
) -> Result<SessionSelection, JsValue> {
    let current_ms = now_ms();
    let (existing, session_count) = SESSION_STORE.with(|store| {
        let mut sessions = store.borrow_mut();
        sessions.retain(|_, entry| {
            entry.attachments > 0
                || current_ms.saturating_sub(entry.session.last_touch_ms) < SESSION_IDLE_MS
        });
        (
            sessions.get(key).map(|entry| entry.session.clone()),
            sessions.len(),
        )
    });

    if let Some(session) = &existing {
        let reuse_allowed = session.remote_public_key.is_some()
            && declared_client_key.is_some()
            && declared_client_key == session.remote_public_key;
        if reuse_allowed {
            if session.client_algorithm != client_algorithm {
                return Err(js_error(
                    "reconnecting peer changed its secure-session encryption algorithm",
                ));
            }
            let mut pending = session.clone();
            if a_session_generation == Some(session.generation) {
                return Ok(SessionSelection {
                    action: PeerConnSessionActionPb::Join as i32,
                    generation: session.generation,
                    root_key_for_peer: None,
                    initial_epoch: 0,
                    pending,
                });
            }
            let mut sync_epoch = pending.send_epoch;
            for direction_slots in pending.rx_slots {
                for slot in direction_slots {
                    if slot.valid {
                        sync_epoch = sync_epoch.max(slot.epoch);
                    }
                }
            }
            pending.send_epoch = sync_epoch.wrapping_add(1);
            pending.send_seq = [0, 0];
            pending.send_epoch_started_ms = current_ms;
            pending.send_packets_since_epoch = 0;
            pending.sync_rx_grace = SyncRxGrace {
                slots: pending.rx_slots,
                expires_at_ms: current_ms.saturating_add(SYNC_RX_GRACE_AFTER_MS),
                valid: true,
            };
            pending.rx_slots = [[EpochRxSlot::default(); 2]; 2];
            pending.decrypt_fail_count = 0;
            let initial_epoch = pending.send_epoch;
            return Ok(SessionSelection {
                action: PeerConnSessionActionPb::Sync as i32,
                generation: session.generation,
                root_key_for_peer: Some(session.root_key),
                initial_epoch,
                pending,
            });
        }
    }

    if existing.is_none() && session_count >= MAX_STORED_SESSIONS {
        return Err(js_error("secure peer session capacity exceeded"));
    }
    let generation = match &existing {
        Some(session) => session
            .generation
            .checked_add(1)
            .ok_or_else(|| js_error("secure session generation exhausted"))?,
        None => 1,
    };
    let root_key = random_32()?;
    let pending = StoredSession {
        root_key,
        generation,
        send_epoch: 0,
        send_seq: [0, 0],
        send_epoch_started_ms: current_ms,
        send_packets_since_epoch: 0,
        rx_slots: [[EpochRxSlot::default(); 2]; 2],
        sync_rx_grace: SyncRxGrace::default(),
        decrypt_fail_count: 0,
        client_algorithm: client_algorithm.to_string(),
        remote_public_key: None,
        last_touch_ms: current_ms,
    };
    Ok(SessionSelection {
        action: PeerConnSessionActionPb::Create as i32,
        generation,
        root_key_for_peer: Some(root_key),
        initial_epoch: 0,
        pending,
    })
}

fn random_32() -> Result<[u8; 32], JsValue> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(display_error)?;
    Ok(bytes)
}

fn declared_client_key(
    message: &PeerConnNoiseMsg1Pb,
) -> Result<Option<[u8; 32]>, JsValue> {
    let encrypted = message.features.iter().any(|f| f == ROOT_FEATURE);
    match (encrypted, message.client_static_pubkey.as_deref()) {
        (false, None) => Ok(None),
        (true, Some(key)) if message.a_conn_id.is_some() => key
            .try_into()
            .map(Some)
            .map_err(|_| js_error("invalid client key declaration")),
        _ => Err(js_error("invalid client key declaration")),
    }
}

fn uuid_bytes(id: &Uuid) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    bytes[0..4].copy_from_slice(&id.part1.to_be_bytes());
    bytes[4..8].copy_from_slice(&id.part2.to_be_bytes());
    bytes[8..12].copy_from_slice(&id.part3.to_be_bytes());
    bytes[12..16].copy_from_slice(&id.part4.to_be_bytes());
    bytes
}

/// 官方 RootContext::encrypt：Noise N 把 session root 加密到客户端声明
/// 公钥，prologue 绑定 msg1 哈希、客户端网络名、双端 peer_id、双 conn_id、
/// 客户端公钥、action、generation、initial_epoch。
fn encrypt_root_key(
    msg1_hash: &[u8],
    network_name: &str,
    client_id: u32,
    server_id: u32,
    client_key: &[u8; 32],
    message: &PeerConnNoiseMsg2Pb,
    root: &[u8; 32],
) -> Result<Vec<u8>, JsValue> {
    let a_conn_id = message
        .a_conn_id_echo
        .as_ref()
        .ok_or_else(|| js_error("missing connection id"))?;
    let b_conn_id = message
        .b_conn_id
        .as_ref()
        .ok_or_else(|| js_error("missing connection id"))?;
    let mut prologue = b"easytier-peerconn-root-v1/server-to-client".to_vec();
    prologue.extend_from_slice(msg1_hash);
    prologue.extend_from_slice(&(network_name.len() as u32).to_be_bytes());
    prologue.extend_from_slice(network_name.as_bytes());
    prologue.extend_from_slice(&client_id.to_be_bytes());
    prologue.extend_from_slice(&server_id.to_be_bytes());
    prologue.extend_from_slice(&uuid_bytes(a_conn_id));
    prologue.extend_from_slice(&uuid_bytes(b_conn_id));
    prologue.extend_from_slice(client_key);
    prologue.extend_from_slice(&message.action.to_be_bytes());
    prologue.extend_from_slice(&message.b_session_generation.to_be_bytes());
    prologue.extend_from_slice(&message.initial_epoch.to_be_bytes());

    let params: NoiseParams = ROOT_PATTERN.parse().map_err(display_error)?;
    let mut sender = Builder::new(params)
        .prologue(&prologue)
        .map_err(display_error)?
        .remote_public_key(client_key)
        .map_err(display_error)?
        .build_initiator()
        .map_err(display_error)?;
    let mut ciphertext = vec![0_u8; 80];
    let len = sender
        .write_message(root, &mut ciphertext)
        .map_err(display_error)?;
    if len != 80 {
        return Err(js_error("invalid sealed root length"));
    }
    Ok(ciphertext)
}

fn random_uuid() -> Result<Uuid, JsValue> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(display_error)?;
    Ok(Uuid {
        part1: u32::from_be_bytes(bytes[0..4].try_into().unwrap()),
        part2: u32::from_be_bytes(bytes[4..8].try_into().unwrap()),
        part3: u32::from_be_bytes(bytes[8..12].try_into().unwrap()),
        part4: u32::from_be_bytes(bytes[12..16].try_into().unwrap()),
    })
}

fn decode_key(value: &str, label: &str) -> Result<[u8; 32], JsValue> {
    let decoded = BASE64_STANDARD
        .decode(value)
        .map_err(|_| js_error(&format!("local_{label}_key is not valid base64")))?;
    decoded
        .try_into()
        .map_err(|bytes: Vec<u8>| js_error(&format!("local_{label}_key must decode to 32 bytes, got {}", bytes.len())))
}

fn split_packet(bytes: &[u8]) -> Result<(PacketHeader, &[u8]), JsValue> {
    let header = parse_packet(bytes).map_err(|message| js_error(&message))?;
    let payload = &bytes[HEADER_SIZE..];
    Ok((header, payload))
}

fn wrap_packet(from: u32, to: u32, packet_type: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    join_header_payload(
        PacketHeader {
            from_peer_id: from,
            to_peer_id: to,
            packet_type,
            flags,
            forward_counter: 1,
            reserved: 0,
            len: payload.len() as u32,
        },
        payload,
    )
}

fn join_header_payload(header: PacketHeader, payload: &[u8]) -> Vec<u8> {
    let mut output = header.to_bytes();
    output.extend_from_slice(payload);
    output
}

fn js_error(message: &str) -> JsValue {
    JsValue::from_str(message)
}

fn display_error(error: impl std::fmt::Display) -> JsValue {
    js_error(&error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_direction_is_stable() {
        assert_eq!(direction_index(1, 2), 0);
        assert_eq!(direction_index(2, 1), 1);
    }

    #[test]
    fn export_state_roundtrip_rounds_slots() {
        let slot = EpochRxSlot {
            epoch: 7,
            window: ReplayWindow256 {
                max_seq: 42,
                bitmap: [0xaa; 32],
                valid: true,
            },
            last_rx_ms: 1234,
            valid: true,
        };
        let encoded = encode_slot(&slot);
        assert_eq!(encoded.window.bitmap_hex.len(), 64);
        let decoded = decode_slot(&encoded).unwrap();
        assert_eq!(decoded.epoch, 7);
        assert_eq!(decoded.window.max_seq, 42);
        assert_eq!(decoded.window.bitmap, [0xaa; 32]);
        assert!(decoded.window.valid);
    }
}
