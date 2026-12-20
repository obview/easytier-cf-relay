// Copyright (c) 2026 fordes123 and easytier-edge contributors
// Adapted for easytier-cf-relay (EasyTier Secure Mode shared-node identity).
// Licensed under the GNU Lesser General Public License v3.0 (see LICENSE).

pub mod peer_rpc {
    include!(concat!(env!("OUT_DIR"), "/peer_rpc.rs"));
}

pub mod common {
    include!(concat!(env!("OUT_DIR"), "/common.rs"));
}

pub mod error {
    include!(concat!(env!("OUT_DIR"), "/error.rs"));
}

/// 同时实现 prost::Message 与 serde 的时间戳类型。
/// 通过 extern_path 替代生成代码中的 google.protobuf.Timestamp。
#[derive(Clone, Copy, PartialEq, ::prost::Message, serde::Serialize, serde::Deserialize)]
pub struct Timestamp {
    #[prost(int64, tag = "1")]
    pub seconds: i64,
    #[prost(int32, tag = "2")]
    pub nanos: i32,
}

impl From<prost_types::Timestamp> for Timestamp {
    fn from(t: prost_types::Timestamp) -> Self {
        Timestamp {
            seconds: t.seconds,
            nanos: t.nanos,
        }
    }
}

impl From<Timestamp> for prost_types::Timestamp {
    fn from(t: Timestamp) -> Self {
        prost_types::Timestamp {
            seconds: t.seconds,
            nanos: t.nanos,
        }
    }
}
