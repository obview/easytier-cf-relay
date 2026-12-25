/* tslint:disable */
/* eslint-disable */

export class SecurePeer {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * 以共享节点身份生成 Noise 消息二。
     *
     * 不接收、不持有网络密钥：b_network_name 按官方服务端规则回
     * `fg-<client_network_name>`（始终不等于客户端网络名，且不泄露中继真实网络名），
     * role_hint = 2，secret_proof_32 = None。
     * `server_network_name` 仅用于强制校验「客户端网络名 != 中继配置网络名」。
     */
    build_msg2(server_network_name: string): Uint8Array;
    /**
     * JS 侧摘要校验（isDigestAllowed）通过后调用：把 pending 会话晋升进
     * 共享会话表并绑定 msg3 已证明的设备公钥，此后才算 authenticated
     * （可加解密、可 export_state）。摘要失败时 JS 直接丢弃本连接，
     * pending 随对象释放，旧会话与绑定原样保留。
     */
    confirm_authenticated(): void;
    /**
     * 使用 EasyTier 分代流量密钥解密节点直达服务器的数据包。
     * 节点间转发包必须绕过此方法并保持原始密文。
     */
    decrypt_packet(packet: Uint8Array): Uint8Array;
    /**
     * 加密服务器发往节点的控制包。Ping、Pong 和 Noise 帧由 JavaScript 直接发送。
     */
    encrypt_packet(packet: Uint8Array): Uint8Array;
    /**
     * 导出可放入 WebSocket attachment 的完整会话状态（JSON 字符串）。
     */
    export_state(): string;
    /**
     * 完成 Noise XX 交换并返回 msg3 中的 secret_digest（不验证 HMAC 证明）。
     * 摘要是否正确由 JS 侧按 ALLOWED_NETWORKS 白名单校验。
     */
    finish_msg3(packet: Uint8Array): string;
    /**
     * 从 attachment 恢复会话状态。
     *
     * 安全关键：恢复后第一件事是把发送 epoch +1、两个方向序号清零——
     * 绝不允许同一 (epoch, seq) 用同一把密钥加密两次（AES-GCM nonce 复用 =
     * 明文泄露）。客户端最多接受接收 epoch 领先 3，+1 在范围内。
     * 接收侧防重放窗口原样保留，不放松重放保护。
     */
    import_state(state_json: string): void;
    is_authenticated(): boolean;
    constructor(local_private_key_base64: string, local_public_key_base64: string, server_peer_id: number);
    /**
     * 解析 EasyTier Noise 消息一并返回连接请求的网络名。
     * 本节点是共享节点：是否允许该网络由 JS 侧 ALLOWED_NETWORKS 白名单决定。
     */
    read_msg1(packet: Uint8Array): string;
}

export function build_packet(from_peer_id: number, to_peer_id: number, packet_type: number, payload: Uint8Array): Uint8Array;

export function inspect_packet(bytes: Uint8Array): Uint32Array;

export function prepare_forward(bytes: Uint8Array): Uint8Array;

export function prepare_pong(bytes: Uint8Array): Uint8Array;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_securepeer_free: (a: number, b: number) => void;
    readonly build_packet: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly inspect_packet: (a: number, b: number, c: number) => void;
    readonly prepare_forward: (a: number, b: number, c: number) => void;
    readonly prepare_pong: (a: number, b: number, c: number) => void;
    readonly securepeer_build_msg2: (a: number, b: number, c: number, d: number) => void;
    readonly securepeer_confirm_authenticated: (a: number, b: number) => void;
    readonly securepeer_decrypt_packet: (a: number, b: number, c: number, d: number) => void;
    readonly securepeer_encrypt_packet: (a: number, b: number, c: number, d: number) => void;
    readonly securepeer_export_state: (a: number, b: number) => void;
    readonly securepeer_finish_msg3: (a: number, b: number, c: number, d: number) => void;
    readonly securepeer_import_state: (a: number, b: number, c: number, d: number) => void;
    readonly securepeer_is_authenticated: (a: number) => number;
    readonly securepeer_new: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly securepeer_read_msg1: (a: number, b: number, c: number, d: number) => void;
    readonly __wbindgen_export: (a: number) => void;
    readonly __wbindgen_add_to_stack_pointer: (a: number) => number;
    readonly __wbindgen_export2: (a: number, b: number) => number;
    readonly __wbindgen_export3: (a: number, b: number, c: number) => void;
    readonly __wbindgen_export4: (a: number, b: number, c: number, d: number) => number;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
