//! Binary multiplexed WebSocket wire protocol between `tacive-cloud` and `tacive-runner`.
//!
//! Frame layout:
//! `[ 1 byte: frame_type ] [ 4 bytes u32 BE: json_header_len ] [ json_header bytes ] [ optional raw payload bytes ]`

use std::collections::BTreeMap;
use std::fmt;

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tacive_sdk::RateHint;
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 1;
pub const HEARTBEAT_SECS: u64 = 15;
pub const DEAD_TIMEOUT_SECS: u64 = 30;
pub const MAX_HEADER_BYTES: usize = 256 * 1024;
pub const MAX_CHUNK_BYTES: usize = 64 * 1024;
pub const CREDIT_WINDOW_CHUNKS: u32 = 4;

const FRAME_HELLO: u8 = 1;
const FRAME_WELCOME: u8 = 2;
const FRAME_DISPATCH_HEAD: u8 = 3;
const FRAME_BODY_CHUNK: u8 = 4;
const FRAME_CHUNK_ACK: u8 = 5;
const FRAME_DISPATCH_ACK: u8 = 6;
const FRAME_RESPONSE_HEAD: u8 = 7;
const FRAME_RUNNER_ERROR: u8 = 8;
const FRAME_CANCEL: u8 = 9;
const FRAME_SERVER_DRAIN: u8 = 10;
const FRAME_RUNNER_DRAIN: u8 = 11;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("frame truncated (expected at least {expected} bytes, got {actual})")]
    Truncated { expected: usize, actual: usize },
    #[error("unknown frame type tag `{0}`")]
    UnknownFrameType(u8),
    #[error("frame header length {0} exceeds maximum {MAX_HEADER_BYTES}")]
    HeaderTooLarge(usize),
    #[error("frame payload length {0} exceeds maximum chunk size {MAX_CHUNK_BYTES}")]
    PayloadTooLarge(usize),
    #[error("unexpected payload bytes ({0}) on control frame")]
    UnexpectedPayload(usize),
    #[error("invalid JSON header: {0}")]
    InvalidJson(#[from] serde_json::Error),
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct DispatchHead {
    pub req_id: String,
    pub source_id: String,
    pub handler: String,
    pub origin: String,
    #[serde(default)]
    pub config: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_or_refs: Option<serde_json::Value>,
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<usize>,
    pub max_body_bytes: usize,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_id: Option<String>,
}

impl fmt::Debug for DispatchHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "authorization"
                        | "proxy-authorization"
                        | "cookie"
                        | "set-cookie"
                        | "x-api-key"
                        | "x-amz-access-token"
                ) || lower.starts_with("x-tacive-")
                {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("DispatchHead")
            .field("req_id", &self.req_id)
            .field("source_id", &self.source_id)
            .field("handler", &self.handler)
            .field("origin", &self.origin)
            .field("has_secrets", &self.secrets_or_refs.is_some())
            .field("timeout_ms", &self.timeout_ms)
            .field("max_rows", &self.max_rows)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("read_only", &self.read_only)
            .field("method", &self.method)
            .field("path", &self.path)
            .field("headers", &redacted_headers)
            .field("query_id", &self.query_id)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub enum TunnelFrame {
    Hello {
        protocol_version: u16,
        replica_id: String,
        runner_version: String,
        capabilities: Vec<String>,
        read_only: bool,
        allow_hosts_summary: Vec<String>,
        max_in_flight: u32,
    },
    Welcome {
        conn_id: String,
        heartbeat_secs: u64,
        max_chunk_bytes: usize,
        latest_version: String,
        min_protocol_version: u16,
    },
    DispatchHead(Box<DispatchHead>),
    BodyChunk {
        req_id: String,
        seq: u32,
        end_stream: bool,
        payload: Bytes,
    },
    ChunkAck {
        req_id: String,
        acked_seq: u32,
    },
    DispatchAck {
        req_id: String,
    },
    ResponseHead {
        req_id: String,
        status: u16,
        headers: Vec<(String, String)>,
        rate_hint: Option<RateHint>,
        log_attrs: BTreeMap<String, serde_json::Value>,
    },
    RunnerError {
        req_id: String,
        status: u16,
        code: String,
        message: String,
        retryable: bool,
    },
    Cancel {
        req_id: String,
        query_id: Option<String>,
    },
    ServerDrain {
        deadline_ms: u64,
        reconnect_jitter_ms: u64,
    },
    RunnerDrain,
}

impl fmt::Debug for TunnelFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello {
                protocol_version,
                replica_id,
                runner_version,
                capabilities,
                read_only,
                max_in_flight,
                ..
            } => f
                .debug_struct("Hello")
                .field("protocol_version", protocol_version)
                .field("replica_id", replica_id)
                .field("runner_version", runner_version)
                .field("capabilities", capabilities)
                .field("read_only", read_only)
                .field("max_in_flight", max_in_flight)
                .finish(),
            Self::Welcome {
                conn_id,
                heartbeat_secs,
                max_chunk_bytes,
                latest_version,
                min_protocol_version,
            } => f
                .debug_struct("Welcome")
                .field("conn_id", conn_id)
                .field("heartbeat_secs", heartbeat_secs)
                .field("max_chunk_bytes", max_chunk_bytes)
                .field("latest_version", latest_version)
                .field("min_protocol_version", min_protocol_version)
                .finish(),
            Self::DispatchHead(head) => f.debug_tuple("DispatchHead").field(head).finish(),
            Self::BodyChunk {
                req_id,
                seq,
                end_stream,
                payload,
            } => f
                .debug_struct("BodyChunk")
                .field("req_id", req_id)
                .field("seq", seq)
                .field("end_stream", end_stream)
                .field("payload_len", &payload.len())
                .finish(),
            Self::ChunkAck { req_id, acked_seq } => f
                .debug_struct("ChunkAck")
                .field("req_id", req_id)
                .field("acked_seq", acked_seq)
                .finish(),
            Self::DispatchAck { req_id } => f
                .debug_struct("DispatchAck")
                .field("req_id", req_id)
                .finish(),
            Self::ResponseHead {
                req_id,
                status,
                headers,
                ..
            } => f
                .debug_struct("ResponseHead")
                .field("req_id", req_id)
                .field("status", status)
                .field("header_count", &headers.len())
                .finish(),
            Self::RunnerError {
                req_id,
                status,
                code,
                retryable,
                ..
            } => f
                .debug_struct("RunnerError")
                .field("req_id", req_id)
                .field("status", status)
                .field("code", code)
                .field("retryable", retryable)
                .finish(),
            Self::Cancel { req_id, query_id } => f
                .debug_struct("Cancel")
                .field("req_id", req_id)
                .field("query_id", query_id)
                .finish(),
            Self::ServerDrain {
                deadline_ms,
                reconnect_jitter_ms,
            } => f
                .debug_struct("ServerDrain")
                .field("deadline_ms", deadline_ms)
                .field("reconnect_jitter_ms", reconnect_jitter_ms)
                .finish(),
            Self::RunnerDrain => f.write_str("RunnerDrain"),
        }
    }
}

#[derive(Serialize)]
struct HelloHeader<'a> {
    protocol_version: u16,
    replica_id: &'a str,
    runner_version: &'a str,
    capabilities: &'a [String],
    read_only: bool,
    allow_hosts_summary: &'a [String],
    max_in_flight: u32,
}

#[derive(Deserialize)]
struct HelloHeaderOwned {
    protocol_version: u16,
    replica_id: String,
    runner_version: String,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    allow_hosts_summary: Vec<String>,
    #[serde(default = "default_max_in_flight")]
    max_in_flight: u32,
}

fn default_max_in_flight() -> u32 {
    64
}

#[derive(Serialize)]
struct WelcomeHeader<'a> {
    conn_id: &'a str,
    heartbeat_secs: u64,
    max_chunk_bytes: usize,
    latest_version: &'a str,
    min_protocol_version: u16,
}

#[derive(Deserialize)]
struct WelcomeHeaderOwned {
    conn_id: String,
    heartbeat_secs: u64,
    max_chunk_bytes: usize,
    #[serde(default)]
    latest_version: String,
    #[serde(default = "default_min_protocol_version")]
    min_protocol_version: u16,
}

fn default_min_protocol_version() -> u16 {
    PROTOCOL_VERSION
}

#[derive(Serialize)]
struct BodyChunkHeader<'a> {
    req_id: &'a str,
    seq: u32,
    end_stream: bool,
}

#[derive(Deserialize)]
struct BodyChunkHeaderOwned {
    req_id: String,
    seq: u32,
    end_stream: bool,
}

#[derive(Serialize)]
struct ChunkAckHeader<'a> {
    req_id: &'a str,
    acked_seq: u32,
}

#[derive(Deserialize)]
struct ChunkAckHeaderOwned {
    req_id: String,
    acked_seq: u32,
}

#[derive(Serialize)]
struct DispatchAckHeader<'a> {
    req_id: &'a str,
}

#[derive(Deserialize)]
struct DispatchAckHeaderOwned {
    req_id: String,
}

#[derive(Serialize)]
struct ResponseHeadHeader<'a> {
    req_id: &'a str,
    status: u16,
    headers: &'a [(String, String)],
    #[serde(skip_serializing_if = "Option::is_none")]
    rate_hint: Option<RateHint>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    log_attrs: &'a BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct ResponseHeadHeaderOwned {
    req_id: String,
    status: u16,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    rate_hint: Option<RateHint>,
    #[serde(default)]
    log_attrs: BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize)]
struct RunnerErrorHeader<'a> {
    req_id: &'a str,
    status: u16,
    code: &'a str,
    message: &'a str,
    retryable: bool,
}

#[derive(Deserialize)]
struct RunnerErrorHeaderOwned {
    req_id: String,
    status: u16,
    code: String,
    message: String,
    #[serde(default)]
    retryable: bool,
}

#[derive(Serialize)]
struct CancelHeader<'a> {
    req_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    query_id: Option<&'a str>,
}

#[derive(Deserialize)]
struct CancelHeaderOwned {
    req_id: String,
    #[serde(default)]
    query_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct ServerDrainHeader {
    deadline_ms: u64,
    reconnect_jitter_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct EmptyHeader {}

pub fn encode_frame(frame: &TunnelFrame) -> Result<Bytes, CodecError> {
    let (tag, header_bytes, payload): (u8, Vec<u8>, &[u8]) = match frame {
        TunnelFrame::Hello {
            protocol_version,
            replica_id,
            runner_version,
            capabilities,
            read_only,
            allow_hosts_summary,
            max_in_flight,
        } => (
            FRAME_HELLO,
            serde_json::to_vec(&HelloHeader {
                protocol_version: *protocol_version,
                replica_id,
                runner_version,
                capabilities,
                read_only: *read_only,
                allow_hosts_summary,
                max_in_flight: *max_in_flight,
            })?,
            &[],
        ),
        TunnelFrame::Welcome {
            conn_id,
            heartbeat_secs,
            max_chunk_bytes,
            latest_version,
            min_protocol_version,
        } => (
            FRAME_WELCOME,
            serde_json::to_vec(&WelcomeHeader {
                conn_id,
                heartbeat_secs: *heartbeat_secs,
                max_chunk_bytes: *max_chunk_bytes,
                latest_version,
                min_protocol_version: *min_protocol_version,
            })?,
            &[],
        ),
        TunnelFrame::DispatchHead(head) => {
            (FRAME_DISPATCH_HEAD, serde_json::to_vec(head.as_ref())?, &[])
        }
        TunnelFrame::BodyChunk {
            req_id,
            seq,
            end_stream,
            payload,
        } => {
            if payload.len() > MAX_CHUNK_BYTES {
                return Err(CodecError::PayloadTooLarge(payload.len()));
            }
            (
                FRAME_BODY_CHUNK,
                serde_json::to_vec(&BodyChunkHeader {
                    req_id,
                    seq: *seq,
                    end_stream: *end_stream,
                })?,
                payload.as_ref(),
            )
        }
        TunnelFrame::ChunkAck { req_id, acked_seq } => (
            FRAME_CHUNK_ACK,
            serde_json::to_vec(&ChunkAckHeader {
                req_id,
                acked_seq: *acked_seq,
            })?,
            &[],
        ),
        TunnelFrame::DispatchAck { req_id } => (
            FRAME_DISPATCH_ACK,
            serde_json::to_vec(&DispatchAckHeader { req_id })?,
            &[],
        ),
        TunnelFrame::ResponseHead {
            req_id,
            status,
            headers,
            rate_hint,
            log_attrs,
        } => (
            FRAME_RESPONSE_HEAD,
            serde_json::to_vec(&ResponseHeadHeader {
                req_id,
                status: *status,
                headers,
                rate_hint: *rate_hint,
                log_attrs,
            })?,
            &[],
        ),
        TunnelFrame::RunnerError {
            req_id,
            status,
            code,
            message,
            retryable,
        } => (
            FRAME_RUNNER_ERROR,
            serde_json::to_vec(&RunnerErrorHeader {
                req_id,
                status: *status,
                code,
                message,
                retryable: *retryable,
            })?,
            &[],
        ),
        TunnelFrame::Cancel { req_id, query_id } => (
            FRAME_CANCEL,
            serde_json::to_vec(&CancelHeader {
                req_id,
                query_id: query_id.as_deref(),
            })?,
            &[],
        ),
        TunnelFrame::ServerDrain {
            deadline_ms,
            reconnect_jitter_ms,
        } => (
            FRAME_SERVER_DRAIN,
            serde_json::to_vec(&ServerDrainHeader {
                deadline_ms: *deadline_ms,
                reconnect_jitter_ms: *reconnect_jitter_ms,
            })?,
            &[],
        ),
        TunnelFrame::RunnerDrain => (
            FRAME_RUNNER_DRAIN,
            serde_json::to_vec(&EmptyHeader {})?,
            &[],
        ),
    };

    if header_bytes.len() > MAX_HEADER_BYTES {
        return Err(CodecError::HeaderTooLarge(header_bytes.len()));
    }

    let mut out = BytesMut::with_capacity(5 + header_bytes.len() + payload.len());
    out.put_u8(tag);
    out.put_u32(header_bytes.len() as u32);
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(payload);
    Ok(out.freeze())
}

pub fn decode_frame(raw: &[u8]) -> Result<TunnelFrame, CodecError> {
    if raw.len() < 5 {
        return Err(CodecError::Truncated {
            expected: 5,
            actual: raw.len(),
        });
    }
    let tag = raw[0];
    let header_len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    if header_len > MAX_HEADER_BYTES {
        return Err(CodecError::HeaderTooLarge(header_len));
    }
    let header_end = 5usize
        .checked_add(header_len)
        .ok_or(CodecError::HeaderTooLarge(header_len))?;
    if raw.len() < header_end {
        return Err(CodecError::Truncated {
            expected: header_end,
            actual: raw.len(),
        });
    }
    let header_slice = &raw[5..header_end];
    let payload_slice = &raw[header_end..];

    if tag != FRAME_BODY_CHUNK && !payload_slice.is_empty() {
        return Err(CodecError::UnexpectedPayload(payload_slice.len()));
    }

    match tag {
        FRAME_HELLO => {
            let h: HelloHeaderOwned = serde_json::from_slice(header_slice)?;
            Ok(TunnelFrame::Hello {
                protocol_version: h.protocol_version,
                replica_id: h.replica_id,
                runner_version: h.runner_version,
                capabilities: h.capabilities,
                read_only: h.read_only,
                allow_hosts_summary: h.allow_hosts_summary,
                max_in_flight: h.max_in_flight,
            })
        }
        FRAME_WELCOME => {
            let h: WelcomeHeaderOwned = serde_json::from_slice(header_slice)?;
            Ok(TunnelFrame::Welcome {
                conn_id: h.conn_id,
                heartbeat_secs: h.heartbeat_secs,
                max_chunk_bytes: h.max_chunk_bytes,
                latest_version: h.latest_version,
                min_protocol_version: h.min_protocol_version,
            })
        }
        FRAME_DISPATCH_HEAD => {
            let head: DispatchHead = serde_json::from_slice(header_slice)?;
            Ok(TunnelFrame::DispatchHead(Box::new(head)))
        }
        FRAME_BODY_CHUNK => {
            if payload_slice.len() > MAX_CHUNK_BYTES {
                return Err(CodecError::PayloadTooLarge(payload_slice.len()));
            }
            let h: BodyChunkHeaderOwned = serde_json::from_slice(header_slice)?;
            Ok(TunnelFrame::BodyChunk {
                req_id: h.req_id,
                seq: h.seq,
                end_stream: h.end_stream,
                payload: Bytes::copy_from_slice(payload_slice),
            })
        }
        FRAME_CHUNK_ACK => {
            let h: ChunkAckHeaderOwned = serde_json::from_slice(header_slice)?;
            Ok(TunnelFrame::ChunkAck {
                req_id: h.req_id,
                acked_seq: h.acked_seq,
            })
        }
        FRAME_DISPATCH_ACK => {
            let h: DispatchAckHeaderOwned = serde_json::from_slice(header_slice)?;
            Ok(TunnelFrame::DispatchAck { req_id: h.req_id })
        }
        FRAME_RESPONSE_HEAD => {
            let h: ResponseHeadHeaderOwned = serde_json::from_slice(header_slice)?;
            Ok(TunnelFrame::ResponseHead {
                req_id: h.req_id,
                status: h.status,
                headers: h.headers,
                rate_hint: h.rate_hint,
                log_attrs: h.log_attrs,
            })
        }
        FRAME_RUNNER_ERROR => {
            let h: RunnerErrorHeaderOwned = serde_json::from_slice(header_slice)?;
            Ok(TunnelFrame::RunnerError {
                req_id: h.req_id,
                status: h.status,
                code: h.code,
                message: h.message,
                retryable: h.retryable,
            })
        }
        FRAME_CANCEL => {
            let h: CancelHeaderOwned = serde_json::from_slice(header_slice)?;
            Ok(TunnelFrame::Cancel {
                req_id: h.req_id,
                query_id: h.query_id,
            })
        }
        FRAME_SERVER_DRAIN => {
            let h: ServerDrainHeader = serde_json::from_slice(header_slice)?;
            Ok(TunnelFrame::ServerDrain {
                deadline_ms: h.deadline_ms,
                reconnect_jitter_ms: h.reconnect_jitter_ms,
            })
        }
        FRAME_RUNNER_DRAIN => {
            let _: EmptyHeader = serde_json::from_slice(header_slice)?;
            Ok(TunnelFrame::RunnerDrain)
        }
        other => Err(CodecError::UnknownFrameType(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_frame_variants() {
        let frames = vec![
            TunnelFrame::Hello {
                protocol_version: PROTOCOL_VERSION,
                replica_id: "rep-1".to_owned(),
                runner_version: "0.1.7".to_owned(),
                capabilities: vec!["postgres".to_owned(), "http".to_owned()],
                read_only: true,
                allow_hosts_summary: vec!["10.0.4.12:5432".to_owned()],
                max_in_flight: 32,
            },
            TunnelFrame::Welcome {
                conn_id: "conn_abc".to_owned(),
                heartbeat_secs: HEARTBEAT_SECS,
                max_chunk_bytes: MAX_CHUNK_BYTES,
                latest_version: "0.1.7".to_owned(),
                min_protocol_version: 1,
            },
            TunnelFrame::DispatchHead(Box::new(DispatchHead {
                req_id: "req_1".to_owned(),
                source_id: "orders-db".to_owned(),
                handler: "postgres".to_owned(),
                origin: "prod-ro.internal:5432".to_owned(),
                config: serde_json::json!({"database": "app"}),
                secrets_or_refs: Some(serde_json::json!({"password": "env:PG_PASS"})),
                timeout_ms: 30_000,
                max_rows: Some(1_000),
                max_body_bytes: 4 * 1024 * 1024,
                read_only: true,
                method: Some("POST".to_owned()),
                path: Some("/query".to_owned()),
                headers: vec![("authorization".to_owned(), "Bearer topsecret".to_owned())],
                query_id: Some("q-99".to_owned()),
            })),
            TunnelFrame::BodyChunk {
                req_id: "req_1".to_owned(),
                seq: 0,
                end_stream: false,
                payload: Bytes::from_static(b"hello world"),
            },
            TunnelFrame::ChunkAck {
                req_id: "req_1".to_owned(),
                acked_seq: 3,
            },
            TunnelFrame::DispatchAck {
                req_id: "req_1".to_owned(),
            },
            TunnelFrame::ResponseHead {
                req_id: "req_1".to_owned(),
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                rate_hint: Some(RateHint::rpm(120)),
                log_attrs: BTreeMap::from([(
                    "runnerVersion".to_owned(),
                    serde_json::json!("0.1.7"),
                )]),
            },
            TunnelFrame::RunnerError {
                req_id: "req_1".to_owned(),
                status: 502,
                code: "runner_upstream_error".to_owned(),
                message: "connection refused".to_owned(),
                retryable: true,
            },
            TunnelFrame::Cancel {
                req_id: "req_1".to_owned(),
                query_id: Some("q-99".to_owned()),
            },
            TunnelFrame::ServerDrain {
                deadline_ms: 20_000,
                reconnect_jitter_ms: 1_500,
            },
            TunnelFrame::RunnerDrain,
        ];

        for frame in &frames {
            let encoded = encode_frame(frame).expect("encode succeeds");
            let decoded = decode_frame(&encoded).expect("decode succeeds");
            assert_eq!(&decoded, frame);
        }
    }

    #[test]
    fn debug_redacts_dispatch_secrets_and_auth_headers() {
        let head = DispatchHead {
            req_id: "req_1".to_owned(),
            source_id: "api".to_owned(),
            handler: "http".to_owned(),
            origin: "https://internal.api".to_owned(),
            config: serde_json::json!({}),
            secrets_or_refs: Some(serde_json::json!({"token": "super-secret-value"})),
            timeout_ms: 5_000,
            max_rows: None,
            max_body_bytes: 1024,
            read_only: false,
            method: Some("GET".to_owned()),
            path: Some("/v1".to_owned()),
            headers: vec![("Authorization".to_owned(), "Bearer topsecret".to_owned())],
            query_id: None,
        };
        let dbg = format!("{head:?}");
        assert!(!dbg.contains("super-secret-value"));
        assert!(!dbg.contains("topsecret"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_oversized_chunks_and_headers_and_corrupt_frames() {
        let too_big_payload = TunnelFrame::BodyChunk {
            req_id: "r".to_owned(),
            seq: 0,
            end_stream: true,
            payload: Bytes::from(vec![b'x'; MAX_CHUNK_BYTES + 1]),
        };
        assert!(matches!(
            encode_frame(&too_big_payload),
            Err(CodecError::PayloadTooLarge(_))
        ));

        let mut bad_header_len = BytesMut::new();
        bad_header_len.put_u8(FRAME_DISPATCH_ACK);
        bad_header_len.put_u32((MAX_HEADER_BYTES + 1) as u32);
        assert!(matches!(
            decode_frame(&bad_header_len),
            Err(CodecError::HeaderTooLarge(_))
        ));

        assert!(matches!(
            decode_frame(&[1, 0, 0]),
            Err(CodecError::Truncated { .. })
        ));
        assert!(matches!(
            decode_frame(&[99, 0, 0, 0, 2, b'{', b'}']),
            Err(CodecError::UnknownFrameType(99))
        ));
        assert!(matches!(
            decode_frame(&[FRAME_RUNNER_DRAIN, 0, 0, 0, 2, b'{', b'}', b'x']),
            Err(CodecError::UnexpectedPayload(1))
        ));
    }
}
