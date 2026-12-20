#!/usr/bin/env node
/**
 * 计算 EasyTier 网络摘要（SipHash-1-3，与 easytier-core config/mod.rs
 * generate_digest_from_str 一致）。
 *
 * 安全约定：网络密钥只从 stdin 读取，绝不接受命令行参数、不写文件、不打印。
 * 输入（两行）:
 *   第 1 行: network_name
 *   第 2 行: network_secret（可含其余内容，末尾换行会被去除）
 * 输出: 64 位小写十六进制摘要（32 字节）
 *
 * 示例:
 *   printf '%s\n%s\n' "$NETWORK_NAME" "$NETWORK_SECRET" | node tools/digest.mjs
 */
import { generateNetworkDigest, bytesToHex } from '../src/siphash.js';

let input = '';
process.stdin.setEncoding('utf8');
for await (const chunk of process.stdin) input += chunk;

const nl = input.indexOf('\n');
if (nl < 0) {
  console.error('usage: printf "<network_name>\\n<network_secret>\\n" | node tools/digest.mjs');
  process.exit(2);
}
const networkName = input.slice(0, nl).replace(/\r$/, '');
let networkSecret = input.slice(nl + 1).replace(/\r?\n$/, '');
if (!networkName) {
  console.error('error: empty network_name');
  process.exit(2);
}
if (!networkSecret) {
  console.error('error: empty network_secret');
  process.exit(2);
}
const digest = generateNetworkDigest(networkName, networkSecret, 32);
process.stdout.write(bytesToHex(digest) + '\n');
