#!/usr/bin/env bash
# 从 EasyTier 魔改版（2.7.0-custom-0fefd3bb）proto 重新生成静态 Protobuf 模块
# （src/proto_gen.js）。
#
# 背景：Cloudflare Workers 禁止 eval / new Function，protobufjs 反射模式
# （Root.fromJSON + 运行期 codegen）不可用，必须使用 pbjs 静态代码生成。
#
# 用法：
#   ./tools/regen_proto.sh [proto 目录]
#   默认目录：wasm/protos（随仓库 vendored 的魔改版 peer_rpc/common/error +
#   annotations 依赖，WASM 构建与 JS 静态生成共用同一份 schema）
#
# 说明：
# - 仅生成 encode/decode（--no-create/--no-verify/--no-convert 等），
#   覆盖 peer_rpc.proto + common.proto + error.proto 全部消息；
# - 生成产物依赖 protobufjs ^8（运行时）与 long（64 位精度）；
# - 来源声明写入产物头注释（源标识 + 输入文件 sha256 + 生成日期）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC_DIR="${1:-$ROOT/wasm/protos}"

if [ ! -f "$SRC_DIR/peer_rpc.proto" ]; then
  echo "error: $SRC_DIR/peer_rpc.proto not found" >&2
  echo "usage: $0 [easytier-proto/proto 目录]" >&2
  exit 1
fi
if [ ! -f "$SRC_DIR/annotations.proto" ]; then
  echo "error: $SRC_DIR/annotations.proto not found (common.proto imports it)" >&2
  exit 1
fi

cd "$ROOT"

SRC_LABEL="${PROTO_SOURCE_LABEL:-EasyTier-Custom 2.7.0-custom-0fefd3bb (easytier-proto/proto vendored at wasm/protos)}"
DIGEST_PEER_RPC="$(sha256sum "$SRC_DIR/peer_rpc.proto" | cut -c1-12)"
DIGEST_COMMON="$(sha256sum "$SRC_DIR/common.proto" | cut -c1-12)"
DIGEST_ERROR="$(sha256sum "$SRC_DIR/error.proto" | cut -c1-12)"
DIGEST_ANNOTATIONS="$(sha256sum "$SRC_DIR/annotations.proto" | cut -c1-12)"
echo "proto source: $SRC_DIR"
echo "  label: $SRC_LABEL"
echo "  inputs: peer_rpc=$DIGEST_PEER_RPC common=$DIGEST_COMMON error=$DIGEST_ERROR annotations=$DIGEST_ANNOTATIONS"

./node_modules/.bin/pbjs \
  -t static-module \
  -w esm \
  --es6 \
  --force-long \
  --no-create \
  --no-verify \
  --no-convert \
  --no-delimited \
  --no-typeurl \
  --no-service \
  -o src/proto_gen.js \
  "$SRC_DIR/peer_rpc.proto" \
  "$SRC_DIR/common.proto" \
  "$SRC_DIR/error.proto"

GEN_DATE="$(date +%Y-%m-%d)"
TMP_HEADER="$(mktemp)"
cat > "$TMP_HEADER" <<HEADER
/**
 * 静态 Protobuf 模块（pbjs 生成，勿手改）——由 tools/regen_proto.sh 重新生成。
 *
 * proto 来源：${SRC_LABEL}；
 * 生成日期：${GEN_DATE}
 * 输入摘要：peer_rpc=${DIGEST_PEER_RPC} common=${DIGEST_COMMON} error=${DIGEST_ERROR} annotations=${DIGEST_ANNOTATIONS}
 */
HEADER
cat "$TMP_HEADER" src/proto_gen.js > src/proto_gen.js.tmp && mv src/proto_gen.js.tmp src/proto_gen.js
rm -f "$TMP_HEADER"

echo "generated: src/proto_gen.js ($(wc -l < src/proto_gen.js) lines)"
echo "validate on the dev side (syntax check + codec smoke tests)"
