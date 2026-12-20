//! WebAssembly secure-mode protocol core for easytier-cf-relay.
//!
//! Derived from fordes123/easytier-edge `wasm/` (LGPL-3.0), adapted to the
//! EasyTier 2.7.0-custom shared-node (SharedNode) identity: the relay never
//! holds the client network secret; msg2 carries role_hint=2 and no proof,
//! and msg3's secret_digest is returned to the JavaScript whitelist layer.

mod packet;
mod proto;
mod secure;

pub use secure::SecurePeer;
