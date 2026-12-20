/**
 * 带宽窗口报告编解码（对齐官方 easytier-core/src/tunnel/bandwidth.rs）。
 *
 * 40 字节 payload 布局（全部小端）：
 *   [0..4]   seq (u32)
 *   [4..8]   magic "ETBW"
 *   [8]      BANDWIDTH_ESTIMATE_VERSION = 2
 *   [9]      reply (0=request / 1=reply)
 *   [10..12] 保留 0
 *   [12..20] estimated_tx_bps (u64)
 *   [20..28] tx_bps (u64)
 *   [28..36] rx_bps (u64)
 *   [36..40] sample_window_us (u32)
 */
export const BANDWIDTH_ESTIMATE_VERSION = 2;
export const WINDOW_REPORT_LEN = 40;
const REPORT_MAGIC = [0x45, 0x54, 0x42, 0x57]; // "ETBW"

export const EMPTY_TRAFFIC_REPORT = Object.freeze({
  estimatedTxBps: 0n,
  txBps: 0n,
  rxBps: 0n,
  sampleWindowUs: 0,
});

function toBigU64(v) {
  if (typeof v === 'bigint') return v < 0n ? 0n : v;
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return 0n;
  return BigInt(Math.floor(n));
}

/** 构造 40B 窗口报告（对应官方 encode_window_report） */
export function encodeWindowReport(seq, report, reply) {
  const out = new Uint8Array(WINDOW_REPORT_LEN);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, Number(seq) >>> 0, true);
  out[4] = REPORT_MAGIC[0];
  out[5] = REPORT_MAGIC[1];
  out[6] = REPORT_MAGIC[2];
  out[7] = REPORT_MAGIC[3];
  out[8] = BANDWIDTH_ESTIMATE_VERSION;
  out[9] = reply ? 1 : 0;
  const r = report || EMPTY_TRAFFIC_REPORT;
  const est = toBigU64(r.estimatedTxBps ?? r.estimated_tx_bps);
  const tx = toBigU64(r.txBps ?? r.tx_bps);
  const rx = toBigU64(r.rxBps ?? r.rx_bps);
  const win = Number(r.sampleWindowUs ?? r.sample_window_us ?? 0);
  dv.setBigUint64(12, est, true);
  dv.setBigUint64(20, tx, true);
  dv.setBigUint64(28, rx, true);
  dv.setUint32(36, Number.isFinite(win) && win > 0 ? Math.min(Math.floor(win), 0xffffffff) : 0, true);
  return out;
}

/** 解析 40B 窗口报告（reply 必须与期望标志一致，对应官方 decode_window_report） */
export function decodeWindowReport(payload, reply) {
  if (!(payload instanceof Uint8Array)) return null;
  if (payload.length !== WINDOW_REPORT_LEN) return null;
  if (payload[4] !== REPORT_MAGIC[0] || payload[5] !== REPORT_MAGIC[1]
      || payload[6] !== REPORT_MAGIC[2] || payload[7] !== REPORT_MAGIC[3]) return null;
  if (payload[8] !== BANDWIDTH_ESTIMATE_VERSION) return null;
  if (payload[9] !== (reply ? 1 : 0)) return null;
  if (payload[10] !== 0 || payload[11] !== 0) return null;
  const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  return {
    seq: dv.getUint32(0, true),
    estimatedTxBps: dv.getBigUint64(12, true),
    txBps: dv.getBigUint64(20, true),
    rxBps: dv.getBigUint64(28, true),
    sampleWindowUs: dv.getUint32(36, true),
  };
}
