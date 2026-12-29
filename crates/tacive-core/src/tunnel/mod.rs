//! Shared BYO Private Tunnel wire protocol, local guardrails, secret references,
//! and outbound HTTP transport abstraction.

pub mod guardrails;
pub mod protocol;
pub mod secret_refs;
pub mod transport;

pub use guardrails::{
    HostPattern, IpNet, TunnelDnsResolver, TunnelGuardrails, load_ca_certificates,
};
pub use protocol::{
    CREDIT_WINDOW_CHUNKS, CodecError, DEAD_TIMEOUT_SECS, DispatchHead, HEARTBEAT_SECS,
    MAX_CHUNK_BYTES, MAX_HEADER_BYTES, PROTOCOL_VERSION, TunnelFrame, decode_frame, encode_frame,
};
pub use secret_refs::{
    SecretRef, SecretRefError, SecretRefResolver, has_cloud_secret_refs, has_secret_refs,
    resolve_secret_value, resolve_secret_value_with, validate_secret_refs_value,
};
pub use transport::{
    OutboundByteStream, OutboundHttpRequest, OutboundHttpResponse, OutboundHttpTransport,
    OutboundRequestBody, ReqwestOutboundTransport, read_stream_bytes_limited,
};
