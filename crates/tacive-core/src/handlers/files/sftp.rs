//! Native SFTP backend powered by `russh` + `russh-sftp` with pinned OpenSSH
//! SHA-256 host-key verification, SSRF-safe address resolution, and a bounded
//! per-source connection pool (critical for legacy SFTP servers).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::StreamExt as _;
use http::StatusCode;
use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode as SftpStatusCode};
use serde::Deserialize;
use serde_json::json;
use tacive_sdk::HandlerError;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as TokioMutex, Semaphore, mpsc};
use tokio::time::Instant;
use uuid::Uuid;

use super::{
    BackendListParams, BackendListResult, BackendReadResult, BackendStreamReadResult,
    DeleteFileResponse, FileBackend, FileEntry, FilesSourceConfig, MoveFileResponse, MoveOptions,
    SftpHostResolver, StreamReadOptions, WriteFileResponse, WriteOptions, filename_glob_matches,
    format_epoch_secs_rfc3339, parse_byte_range_header,
};
use crate::net_guard::{resolve_and_validate_host, validate_host_str};
use crate::tunnel::OutboundByteStream;
use crate::vault::Vault;

const MAX_RECURSIVE_DEPTH: usize = 16;
const MAX_RECURSIVE_DIRS: usize = 256;
const MAX_SFTP_SCAN_ENTRIES: usize = 10_000;
const SFTP_IDLE_TTL: Duration = Duration::from_secs(120);
const SFTP_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const STREAM_CHANNEL_CAP: usize = 8;

#[derive(Default, Deserialize)]
struct SftpSecret {
    username: Option<String>,
    password: Option<String>,
    private_key: Option<String>,
    private_key_pem: Option<String>,
    passphrase: Option<String>,
}

struct SftpClientHandler {
    expected_fingerprint: Option<String>,
    verify_host_key: bool,
    observed_fingerprint: Arc<StdMutex<Option<String>>>,
}

impl client::Handler for SftpClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fp = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        if let Ok(mut guard) = self.observed_fingerprint.lock() {
            *guard = Some(fp.clone());
        }
        if !self.verify_host_key {
            return Ok(true);
        }
        match self.expected_fingerprint.as_deref() {
            Some(expected) => Ok(expected == fp),
            None => Ok(false),
        }
    }
}

struct PooledSftpConn {
    ssh: Handle<SftpClientHandler>,
    sftp: SftpSession,
    canonical_root: Option<String>,
    last_used: Instant,
}

pub struct SftpBackend {
    config: FilesSourceConfig,
    host: String,
    port: u16,
    root_prefix: String,
    block_private_upstreams: bool,
    host_resolver: Option<SftpHostResolver>,
    semaphore: Arc<Semaphore>,
    idle: Arc<TokioMutex<VecDeque<PooledSftpConn>>>,
}

impl SftpBackend {
    pub fn new(
        config: FilesSourceConfig,
        max_concurrent: u32,
        block_private_upstreams: bool,
    ) -> Result<Self, String> {
        let host = config
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "SFTP file source requires a `host`".to_owned())?
            .to_owned();
        validate_host_str(&host, block_private_upstreams)?;
        let max_conns = config.effective_sftp_max_connections(max_concurrent);
        let root_prefix = config.normalized_root_prefix();
        Ok(Self {
            port: config.port,
            config,
            host,
            root_prefix,
            block_private_upstreams,
            host_resolver: None,
            semaphore: Arc::new(Semaphore::new(max_conns)),
            idle: Arc::new(TokioMutex::new(VecDeque::new())),
        })
    }

    pub fn with_host_resolver(mut self, resolver: SftpHostResolver) -> Self {
        self.host_resolver = Some(resolver);
        self
    }

    fn remote_path(&self, virtual_path: &str) -> String {
        let rel = virtual_path.trim_matches('/');
        if self.root_prefix.is_empty() {
            if rel.is_empty() {
                "/".to_owned()
            } else {
                format!("/{rel}")
            }
        } else if rel.is_empty() {
            format!("/{}", self.root_prefix)
        } else {
            format!("/{}/{rel}", self.root_prefix)
        }
    }

    async fn resolve_creds(
        &self,
        source_id: &str,
        vault: &Vault,
    ) -> Result<(String, SftpSecret), HandlerError> {
        let secret: SftpSecret = match vault.get_secret(source_id).await? {
            Some(raw) => serde_json::from_value(raw).map_err(|e| {
                eprintln!(
                    "warning: failed decoding SFTP credentials for source `{source_id}`: {e}"
                );
                HandlerError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid_credential",
                    "failed decoding SFTP credentials",
                )
            })?,
            None => SftpSecret::default(),
        };
        let username = secret
            .username
            .as_deref()
            .or(self.config.username.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "credential_missing",
                    "SFTP source is missing a username",
                )
            })?
            .to_owned();
        Ok((username, secret))
    }

    async fn connect(
        &self,
        source_id: &str,
        vault: &Vault,
    ) -> Result<PooledSftpConn, HandlerError> {
        let (username, secret) = self.resolve_creds(source_id, vault).await?;
        let timeout = self.config.timeout();

        let target_addr = if let Some(ref resolver) = self.host_resolver {
            resolver(self.host.clone(), self.port)
                .await
                .map_err(|msg| {
                    eprintln!(
                        "warning: SFTP host `{}:{}` rejected by resolver: {msg}",
                        self.host, self.port
                    );
                    HandlerError::new(
                        StatusCode::FORBIDDEN,
                        "blocked_upstream",
                        "SFTP host is not permitted",
                    )
                })?
        } else if self.block_private_upstreams {
            let addrs = resolve_and_validate_host(&self.host, self.port, true)
                .await
                .map_err(|e| {
                    eprintln!(
                        "warning: SFTP host `{}:{}` rejected: {e}",
                        self.host, self.port
                    );
                    HandlerError::new(
                        StatusCode::FORBIDDEN,
                        "blocked_upstream",
                        "SFTP host is not permitted",
                    )
                })?;
            addrs.first().copied().ok_or_else(|| {
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "upstream_unreachable",
                    "could not resolve SFTP host",
                )
            })?
        } else {
            tokio::net::lookup_host((self.host.as_str(), self.port))
                .await
                .map_err(|e| {
                    eprintln!(
                        "warning: failed resolving SFTP host `{}:{}`: {e}",
                        self.host, self.port
                    );
                    HandlerError::new(
                        StatusCode::BAD_GATEWAY,
                        "upstream_unreachable",
                        "could not resolve SFTP host",
                    )
                })?
                .next()
                .ok_or_else(|| {
                    HandlerError::new(
                        StatusCode::BAD_GATEWAY,
                        "upstream_unreachable",
                        "SFTP host resolved to no addresses",
                    )
                })?
        };

        let tcp = tokio::time::timeout(timeout, TcpStream::connect(target_addr))
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "storage_timeout",
                    "timed out connecting to SFTP server",
                )
            })?
            .map_err(|e| {
                eprintln!(
                    "warning: could not connect to SFTP server `{}:{}`: {e}",
                    self.host, self.port
                );
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "upstream_unreachable",
                    "could not connect to SFTP server",
                )
            })?;

        let observed_fp = Arc::new(StdMutex::new(None::<String>));
        let expected_fp = self
            .config
            .host_key_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let handler = SftpClientHandler {
            expected_fingerprint: expected_fp.clone(),
            verify_host_key: self.config.verify_host_key,
            observed_fingerprint: Arc::clone(&observed_fp),
        };
        let ssh_cfg = Arc::new(client::Config {
            inactivity_timeout: Some(timeout.max(Duration::from_secs(60))),
            ..client::Config::default()
        });

        let mut ssh = tokio::time::timeout(timeout, client::connect_stream(ssh_cfg, tcp, handler))
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "storage_timeout",
                    "timed out during SFTP handshake",
                )
            })?
            .map_err(|e| {
                let seen = observed_fp.lock().ok().and_then(|g| g.clone());
                if self.config.verify_host_key
                    && let Some(fp) = seen
                {
                    if let Some(exp) = &expected_fp
                        && exp != &fp
                    {
                        return HandlerError::new(
                            StatusCode::BAD_GATEWAY,
                            "host_key_mismatch",
                            format!(
                                "SFTP server host key mismatch. Expected `{exp}`, observed `{fp}`."
                            ),
                        );
                    }
                    if expected_fp.is_none() {
                        return HandlerError::new(
                            StatusCode::BAD_GATEWAY,
                            "host_key_unpinned",
                            format!(
                                "SFTP host key is not pinned. Verify and set host_key_fingerprint to `{fp}`."
                            ),
                        );
                    }
                }
                eprintln!(
                    "warning: SFTP handshake failed for `{}:{}`: {e}",
                    self.host, self.port
                );
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "sftp_handshake_failed",
                    "SFTP handshake failed",
                )
            })?;

        let private_key_str = secret
            .private_key
            .as_deref()
            .or(secret.private_key_pem.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut authenticated = false;
        if let Some(raw_key) = private_key_str {
            let mut key = PrivateKey::from_openssh(raw_key).map_err(|e| {
                eprintln!("warning: could not parse SSH private key: {e}");
                HandlerError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_credential",
                    "could not parse SSH private key",
                )
            })?;
            if key.is_encrypted() {
                let pass = secret.passphrase.as_deref().ok_or_else(|| {
                    HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_credential",
                        "SSH private key is encrypted and requires a passphrase",
                    )
                })?;
                key = key.decrypt(pass).map_err(|_| {
                    HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_credential",
                        "could not decrypt SSH private key with the provided passphrase",
                    )
                })?;
            }
            let hash_alg = if key.algorithm().is_rsa() {
                ssh.best_supported_rsa_hash().await.ok().flatten().flatten()
            } else {
                None
            };
            let auth = ssh
                .authenticate_publickey(
                    username.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                )
                .await
                .map_err(|e| {
                    eprintln!("warning: SFTP public-key authentication error: {e}");
                    HandlerError::new(
                        StatusCode::BAD_GATEWAY,
                        "sftp_auth_failed",
                        "SFTP public-key authentication failed",
                    )
                })?;
            authenticated = auth.success();
        }

        if !authenticated
            && let Some(password) = secret.password.as_deref().filter(|s| !s.is_empty())
        {
            let auth = ssh
                .authenticate_password(username.clone(), password.to_owned())
                .await
                .map_err(|e| {
                    eprintln!("warning: SFTP password authentication error: {e}");
                    HandlerError::new(
                        StatusCode::BAD_GATEWAY,
                        "sftp_auth_failed",
                        "SFTP password authentication failed",
                    )
                })?;
            authenticated = auth.success();
        }

        if !authenticated {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "sftp_auth_failed",
                "SFTP authentication was rejected by the server",
            ));
        }

        let channel = ssh.channel_open_session().await.map_err(|e| {
            eprintln!("warning: could not open SSH session channel: {e}");
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "sftp_session_failed",
                "could not open SFTP session channel",
            )
        })?;
        channel.request_subsystem(true, "sftp").await.map_err(|e| {
            eprintln!("warning: server rejected SFTP subsystem request: {e}");
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "sftp_session_failed",
                "server rejected SFTP subsystem request",
            )
        })?;
        let sftp = SftpSession::new(channel.into_stream()).await.map_err(|e| {
            eprintln!("warning: could not initialize SFTP session: {e}");
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "sftp_session_failed",
                "could not initialize SFTP session",
            )
        })?;
        sftp.set_timeout(timeout.as_secs().max(1));

        Ok(PooledSftpConn {
            ssh,
            sftp,
            canonical_root: None,
            last_used: Instant::now(),
        })
    }

    async fn ensure_canonical_root(
        &self,
        conn: &mut PooledSftpConn,
    ) -> Result<String, russh_sftp::client::error::Error> {
        if let Some(ref cached) = conn.canonical_root {
            return Ok(cached.clone());
        }
        let primary = self.remote_path("/");
        let raw = match conn.sftp.canonicalize(&primary).await {
            Ok(p) => p,
            Err(e) if self.root_prefix.is_empty() && !is_transport_error(&e) => {
                conn.sftp.canonicalize(".").await?
            }
            Err(e) => return Err(e),
        };
        let norm = normalize_remote_dir(&raw);
        conn.canonical_root = Some(norm.clone());
        Ok(norm)
    }

    async fn acquire_conn(
        &self,
        source_id: &str,
        vault: &Vault,
    ) -> Result<(tokio::sync::OwnedSemaphorePermit, PooledSftpConn, bool), HandlerError> {
        let permit = Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| {
                HandlerError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "sftp_pool_closed",
                    "SFTP connection pool is unavailable",
                )
            })?;
        let now = Instant::now();
        while let Some(conn) = self.idle.lock().await.pop_front() {
            if !conn.ssh.is_closed() && now.duration_since(conn.last_used) < SFTP_IDLE_TTL {
                return Ok((permit, conn, true));
            }
        }
        let conn = self.connect(source_id, vault).await?;
        Ok((permit, conn, false))
    }

    async fn release_conn(&self, mut conn: PooledSftpConn, healthy: bool) {
        if healthy && !conn.ssh.is_closed() {
            conn.last_used = Instant::now();
            self.idle.lock().await.push_back(conn);
        }
    }
}

enum SftpGuardError {
    Denied(HandlerError),
    Sftp(russh_sftp::client::error::Error),
}

impl SftpGuardError {
    fn is_transport(&self) -> bool {
        matches!(self, Self::Sftp(e) if is_transport_error(e))
    }

    fn into_handler_error(self) -> HandlerError {
        match self {
            Self::Denied(h) => h,
            Self::Sftp(e) => map_sftp_error(e),
        }
    }
}

fn symlink_denied_error() -> HandlerError {
    HandlerError::new(
        StatusCode::FORBIDDEN,
        "symlink_denied",
        "symbolic links are not permitted on file sources",
    )
}

fn normalize_remote_dir(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn remote_for_root(canonical_root: &str, virtual_path: &str) -> String {
    let rel = virtual_path.trim_matches('/');
    if rel.is_empty() {
        canonical_root.to_owned()
    } else if canonical_root == "/" {
        format!("/{rel}")
    } else {
        format!("{canonical_root}/{rel}")
    }
}

fn is_within_root(canonical_root: &str, resolved: &str) -> bool {
    let norm = normalize_remote_dir(resolved);
    if canonical_root == "/" {
        return norm.starts_with('/');
    }
    norm == canonical_root
        || norm
            .strip_prefix(canonical_root)
            .is_some_and(|rest| rest.starts_with('/'))
}

async fn verify_no_symlink_escape(
    sftp: &SftpSession,
    canonical_root: &str,
    remote: &str,
    allow_missing_leaf: bool,
) -> Result<Option<FileAttributes>, SftpGuardError> {
    let rel = if canonical_root == "/" {
        if remote == "/" {
            ""
        } else {
            remote.strip_prefix('/').unwrap_or(remote)
        }
    } else if remote == canonical_root {
        ""
    } else {
        match remote
            .strip_prefix(canonical_root)
            .and_then(|s| s.strip_prefix('/'))
        {
            Some(r) => r,
            None => return Err(SftpGuardError::Denied(symlink_denied_error())),
        }
    };

    if rel.is_empty() {
        return Ok(None);
    }

    let segments: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let mut cur = if canonical_root == "/" {
        String::new()
    } else {
        canonical_root.to_owned()
    };
    let mut deepest_existing: Option<String> = None;
    let mut leaf_meta: Option<FileAttributes> = None;

    for (idx, seg) in segments.iter().enumerate() {
        cur.push('/');
        cur.push_str(seg);
        match sftp.symlink_metadata(&cur).await {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SftpGuardError::Denied(symlink_denied_error()));
                }
                deepest_existing = Some(cur.clone());
                if idx + 1 == segments.len() {
                    leaf_meta = Some(meta);
                }
            }
            Err(russh_sftp::client::error::Error::Status(st))
                if st.status_code == SftpStatusCode::NoSuchFile && allow_missing_leaf =>
            {
                break;
            }
            Err(e) => return Err(SftpGuardError::Sftp(e)),
        }
    }
    if let Some(deepest) = deepest_existing {
        let resolved = sftp
            .canonicalize(&deepest)
            .await
            .map_err(SftpGuardError::Sftp)?;
        if !is_within_root(canonical_root, &resolved) {
            return Err(SftpGuardError::Denied(symlink_denied_error()));
        }
    }
    Ok(leaf_meta)
}

async fn verify_child_dir(
    sftp: &SftpSession,
    canonical_root: &str,
    child_remote: &str,
) -> Result<(), SftpGuardError> {
    let meta = sftp
        .symlink_metadata(child_remote)
        .await
        .map_err(SftpGuardError::Sftp)?;
    if meta.file_type().is_symlink() {
        return Err(SftpGuardError::Denied(symlink_denied_error()));
    }
    let resolved = sftp
        .canonicalize(child_remote)
        .await
        .map_err(SftpGuardError::Sftp)?;
    if !is_within_root(canonical_root, &resolved) {
        return Err(SftpGuardError::Denied(symlink_denied_error()));
    }
    Ok(())
}

/// Walk the destination path once: reject any symlink segment, optionally create missing
/// parent directories, verify the deepest existing path resolves within `canonical_root`,
/// and return whether the leaf currently exists.
async fn verify_and_prepare_parents(
    sftp: &SftpSession,
    canonical_root: &str,
    remote: &str,
    create_parents: bool,
) -> Result<bool, SftpGuardError> {
    let rel = if canonical_root == "/" {
        remote.strip_prefix('/').unwrap_or(remote)
    } else {
        match remote
            .strip_prefix(canonical_root)
            .and_then(|s| s.strip_prefix('/'))
        {
            Some(r) => r,
            None => return Err(SftpGuardError::Denied(symlink_denied_error())),
        }
    };

    let segments: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Ok(true);
    }

    let mut cur = if canonical_root == "/" {
        String::new()
    } else {
        canonical_root.to_owned()
    };
    let mut deepest_existing: Option<String> = None;
    let mut leaf_exists = false;
    let mut missing_parent = false;

    for (idx, seg) in segments.iter().enumerate() {
        let is_leaf = idx + 1 == segments.len();
        cur.push('/');
        cur.push_str(seg);
        if missing_parent {
            if is_leaf {
                break;
            }
            if create_parents {
                match sftp.create_dir(&cur).await {
                    Ok(()) => {
                        deepest_existing = Some(cur.clone());
                    }
                    Err(russh_sftp::client::error::Error::Status(create_st))
                        if create_st.status_code == SftpStatusCode::Failure =>
                    {
                        let meta = sftp
                            .symlink_metadata(&cur)
                            .await
                            .map_err(SftpGuardError::Sftp)?;
                        if meta.file_type().is_symlink() {
                            return Err(SftpGuardError::Denied(symlink_denied_error()));
                        }
                        deepest_existing = Some(cur.clone());
                    }
                    Err(e) => return Err(SftpGuardError::Sftp(e)),
                }
            }
            continue;
        }

        match sftp.symlink_metadata(&cur).await {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SftpGuardError::Denied(symlink_denied_error()));
                }
                deepest_existing = Some(cur.clone());
                if is_leaf {
                    leaf_exists = true;
                }
            }
            Err(russh_sftp::client::error::Error::Status(st))
                if st.status_code == SftpStatusCode::NoSuchFile =>
            {
                if is_leaf {
                    break;
                }
                missing_parent = true;
                if create_parents {
                    match sftp.create_dir(&cur).await {
                        Ok(()) => {
                            deepest_existing = Some(cur.clone());
                        }
                        Err(russh_sftp::client::error::Error::Status(create_st))
                            if create_st.status_code == SftpStatusCode::Failure =>
                        {
                            let meta = sftp
                                .symlink_metadata(&cur)
                                .await
                                .map_err(SftpGuardError::Sftp)?;
                            if meta.file_type().is_symlink() {
                                return Err(SftpGuardError::Denied(symlink_denied_error()));
                            }
                            deepest_existing = Some(cur.clone());
                        }
                        Err(e) => return Err(SftpGuardError::Sftp(e)),
                    }
                }
            }
            Err(e) => return Err(SftpGuardError::Sftp(e)),
        }
    }

    if let Some(deepest) = deepest_existing {
        let resolved = sftp
            .canonicalize(&deepest)
            .await
            .map_err(SftpGuardError::Sftp)?;
        if !is_within_root(canonical_root, &resolved) {
            return Err(SftpGuardError::Denied(symlink_denied_error()));
        }
    }
    Ok(leaf_exists)
}

fn temp_sibling_path(remote: &str) -> String {
    let id = Uuid::new_v4().simple();
    match remote.rsplit_once('/') {
        Some(("", _)) => format!("/.tacive-tmp-{id}"),
        Some((parent, _)) => format!("{parent}/.tacive-tmp-{id}"),
        None => format!(".tacive-tmp-{id}"),
    }
}

async fn atomic_commit_temp(
    sftp: &SftpSession,
    tmp_path: &str,
    remote: &str,
    if_not_exists: bool,
) -> Result<(), HandlerError> {
    let rename_res = if if_not_exists {
        sftp.rename(tmp_path, remote).await
    } else {
        match sftp.posix_rename(tmp_path, remote).await {
            Ok(true) => Ok(()),
            Ok(false) => sftp.rename(tmp_path, remote).await,
            Err(_) => {
                if sftp.symlink_metadata(remote).await.is_ok() {
                    let _ = sftp.remove_file(remote).await;
                }
                sftp.rename(tmp_path, remote).await
            }
        }
    };
    if let Err(e) = rename_res {
        let _ = sftp.remove_file(tmp_path).await;
        if if_not_exists
            && matches!(
                e,
                russh_sftp::client::error::Error::Status(ref st)
                    if st.status_code == SftpStatusCode::Failure
            )
        {
            return Err(HandlerError::new(
                StatusCode::CONFLICT,
                "already_exists",
                "a file already exists at the destination path",
            ));
        }
        return Err(map_sftp_error(e));
    }
    Ok(())
}

#[async_trait]
impl FileBackend for SftpBackend {
    async fn list(
        &self,
        source_id: &str,
        vault: &Vault,
        params: BackendListParams,
    ) -> Result<BackendListResult, HandlerError> {
        for attempt in 0..2 {
            let (_permit, mut conn, reused) = self.acquire_conn(source_id, vault).await?;
            let outcome: Result<(Vec<FileEntry>, bool), SftpGuardError> = async {
                let canonical_root = self
                    .ensure_canonical_root(&mut conn)
                    .await
                    .map_err(SftpGuardError::Sftp)?;
                let start_remote = remote_for_root(&canonical_root, &params.prefix);
                let _ = verify_no_symlink_escape(&conn.sftp, &canonical_root, &start_remote, false)
                    .await?;

                let mut queue = VecDeque::new();
                queue.push_back((params.prefix.clone(), start_remote, 0usize));
                let mut visited_dirs = 0usize;
                let mut scanned_entries = 0usize;
                let mut scan_capped = false;
                let mut entries = Vec::new();

                'outer: while let Some((vprefix, remote_dir, depth)) = queue.pop_front() {
                    if visited_dirs >= MAX_RECURSIVE_DIRS {
                        scan_capped = true;
                        break;
                    }
                    visited_dirs += 1;
                    let read_dir = conn
                        .sftp
                        .read_dir(&remote_dir)
                        .await
                        .map_err(SftpGuardError::Sftp)?;

                    for entry in read_dir {
                        if scanned_entries >= MAX_SFTP_SCAN_ENTRIES {
                            scan_capped = true;
                            break 'outer;
                        }
                        let name = entry.file_name();
                        if name == "." || name == ".." {
                            continue;
                        }
                        scanned_entries += 1;
                        let meta = entry.metadata();
                        if meta.file_type().is_symlink() {
                            continue;
                        }
                        let virtual_path = if vprefix == "/" {
                            format!("/{name}")
                        } else {
                            format!("{}/{name}", vprefix.trim_end_matches('/'))
                        };
                        let is_dir = meta.file_type().is_dir();

                        if params.recursive && is_dir && depth < MAX_RECURSIVE_DEPTH {
                            let child_remote = remote_for_root(&canonical_root, &virtual_path);
                            if verify_child_dir(&conn.sftp, &canonical_root, &child_remote)
                                .await
                                .is_ok()
                            {
                                queue.push_back((virtual_path, child_remote, depth + 1));
                            }
                            continue;
                        }

                        if let Some(glob) = params.glob.as_deref()
                            && !filename_glob_matches(glob, &name)
                        {
                            continue;
                        }
                        let modified_secs = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_secs() as i64);
                        if let Some(min_epoch) = params.modified_since
                            && modified_secs.unwrap_or(0) < min_epoch
                        {
                            continue;
                        }
                        entries.push(FileEntry {
                            path: virtual_path,
                            name,
                            is_dir,
                            size: meta.size.unwrap_or(0),
                            modified_at: modified_secs.map(format_epoch_secs_rfc3339),
                            etag: None,
                            content_type: None,
                        });
                    }
                }
                Ok((entries, scan_capped))
            }
            .await;

            match outcome {
                Ok((mut all_entries, scan_capped)) => {
                    self.release_conn(conn, true).await;
                    all_entries.sort_by(|a, b| a.path.cmp(&b.path));
                    let start = params
                        .cursor
                        .as_deref()
                        .and_then(|c| c.parse::<usize>().ok())
                        .unwrap_or(0)
                        .min(all_entries.len());
                    let end = start.saturating_add(params.limit).min(all_entries.len());
                    let truncated = end < all_entries.len() || scan_capped;
                    let next_cursor = (end < all_entries.len()).then(|| end.to_string());
                    let entries = all_entries[start..end].to_vec();

                    return Ok(BackendListResult {
                        entries,
                        truncated,
                        next_cursor,
                    });
                }
                Err(err) => {
                    let transport = err.is_transport();
                    self.release_conn(conn, !transport).await;
                    if attempt == 0 && reused && transport {
                        continue;
                    }
                    return Err(err.into_handler_error());
                }
            }
        }
        unreachable!()
    }

    async fn stat(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
    ) -> Result<FileEntry, HandlerError> {
        for attempt in 0..2 {
            let (_permit, mut conn, reused) = self.acquire_conn(source_id, vault).await?;
            let outcome: Result<FileAttributes, SftpGuardError> = async {
                let canonical_root = self
                    .ensure_canonical_root(&mut conn)
                    .await
                    .map_err(SftpGuardError::Sftp)?;
                let remote = remote_for_root(&canonical_root, path);
                match verify_no_symlink_escape(&conn.sftp, &canonical_root, &remote, false).await? {
                    Some(meta) => Ok(meta),
                    None => conn
                        .sftp
                        .symlink_metadata(&remote)
                        .await
                        .map_err(SftpGuardError::Sftp),
                }
            }
            .await;

            match outcome {
                Ok(meta) => {
                    self.release_conn(conn, true).await;
                    let modified_at = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| format_epoch_secs_rfc3339(d.as_secs() as i64));
                    return Ok(FileEntry {
                        path: path.to_owned(),
                        name: path.rsplit('/').next().unwrap_or("").to_owned(),
                        is_dir: meta.file_type().is_dir(),
                        size: meta.size.unwrap_or(0),
                        modified_at,
                        etag: None,
                        content_type: None,
                    });
                }
                Err(err) => {
                    let transport = err.is_transport();
                    self.release_conn(conn, !transport).await;
                    if attempt == 0 && reused && transport {
                        continue;
                    }
                    return Err(err.into_handler_error());
                }
            }
        }
        unreachable!()
    }

    async fn read(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        offset: u64,
        max_bytes: usize,
    ) -> Result<BackendReadResult, HandlerError> {
        for attempt in 0..2 {
            let (_permit, mut conn, reused) = self.acquire_conn(source_id, vault).await?;
            let open_res = async {
                let canonical_root = self
                    .ensure_canonical_root(&mut conn)
                    .await
                    .map_err(SftpGuardError::Sftp)?;
                let remote = remote_for_root(&canonical_root, path);
                let _ =
                    verify_no_symlink_escape(&conn.sftp, &canonical_root, &remote, false).await?;
                conn.sftp.open(&remote).await.map_err(SftpGuardError::Sftp)
            }
            .await;

            let mut file = match open_res {
                Ok(f) => f,
                Err(err) => {
                    let transport = err.is_transport();
                    self.release_conn(conn, !transport).await;
                    if attempt == 0 && reused && transport {
                        continue;
                    }
                    return Err(err.into_handler_error());
                }
            };

            let meta = file.metadata().await.ok();
            let total_size = meta.as_ref().and_then(|m| m.size);
            let modified_at = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| format_epoch_secs_rfc3339(d.as_secs() as i64));

            if offset > 0
                && let Err(e) = file.seek(std::io::SeekFrom::Start(offset)).await
            {
                let close_ok = tokio::time::timeout(SFTP_CLOSE_TIMEOUT, file.close())
                    .await
                    .is_ok();
                self.release_conn(conn, close_ok).await;
                eprintln!("warning: failed seeking SFTP file: {e}");
                return Err(HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "storage_error",
                    "failed seeking SFTP file",
                ));
            }

            let target = max_bytes.saturating_add(1);
            let mut buf = Vec::with_capacity(target.min(64 * 1024));
            let mut chunk = vec![0u8; 32 * 1024];
            while buf.len() < target {
                let to_read = (target - buf.len()).min(chunk.len());
                match file.read(&mut chunk[..to_read]).await {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => {
                        let close_ok = tokio::time::timeout(SFTP_CLOSE_TIMEOUT, file.close())
                            .await
                            .is_ok();
                        self.release_conn(conn, close_ok).await;
                        eprintln!("warning: failed reading SFTP file: {e}");
                        return Err(HandlerError::new(
                            StatusCode::BAD_GATEWAY,
                            "storage_error",
                            "failed reading SFTP file",
                        ));
                    }
                }
            }
            let close_ok = tokio::time::timeout(SFTP_CLOSE_TIMEOUT, file.close())
                .await
                .is_ok();
            self.release_conn(conn, close_ok).await;

            let truncated = if buf.len() > max_bytes {
                buf.truncate(max_bytes);
                true
            } else {
                total_size.is_some_and(|total| offset.saturating_add(buf.len() as u64) < total)
            };

            return Ok(BackendReadResult {
                data: buf,
                total_size,
                etag: None,
                content_type: None,
                modified_at,
                truncated,
            });
        }
        unreachable!()
    }

    async fn open_read_stream(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        opts: StreamReadOptions,
    ) -> Result<BackendStreamReadResult, HandlerError> {
        for attempt in 0..2 {
            let (permit, mut conn, reused) = self.acquire_conn(source_id, vault).await?;
            let open_res = async {
                let canonical_root = self
                    .ensure_canonical_root(&mut conn)
                    .await
                    .map_err(SftpGuardError::Sftp)?;
                let remote = remote_for_root(&canonical_root, path);
                let _ =
                    verify_no_symlink_escape(&conn.sftp, &canonical_root, &remote, false).await?;
                conn.sftp.open(&remote).await.map_err(SftpGuardError::Sftp)
            }
            .await;

            let mut file = match open_res {
                Ok(f) => f,
                Err(err) => {
                    let transport = err.is_transport();
                    self.release_conn(conn, !transport).await;
                    if attempt == 0 && reused && transport {
                        continue;
                    }
                    return Err(err.into_handler_error());
                }
            };

            let meta = file.metadata().await.ok();
            let total_size = meta.as_ref().and_then(|m| m.size).unwrap_or(0);
            let modified_at = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| format_epoch_secs_rfc3339(d.as_secs() as i64));

            let (status, start, remaining, content_range) = if let Some(ref range_hdr) = opts.range
            {
                match parse_byte_range_header(range_hdr, total_size) {
                    Ok((s, e)) => (
                        StatusCode::PARTIAL_CONTENT,
                        s,
                        Some(e - s + 1),
                        Some(format!("bytes {s}-{e}/{total_size}")),
                    ),
                    Err(err) => {
                        let close_ok = tokio::time::timeout(SFTP_CLOSE_TIMEOUT, file.close())
                            .await
                            .is_ok();
                        self.release_conn(conn, close_ok).await;
                        return Err(err);
                    }
                }
            } else {
                (StatusCode::OK, 0, meta.as_ref().and_then(|m| m.size), None)
            };

            if start > 0
                && let Err(e) = file.seek(std::io::SeekFrom::Start(start)).await
            {
                let close_ok = tokio::time::timeout(SFTP_CLOSE_TIMEOUT, file.close())
                    .await
                    .is_ok();
                self.release_conn(conn, close_ok).await;
                eprintln!("warning: failed seeking SFTP file: {e}");
                return Err(HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "storage_error",
                    "failed seeking SFTP file",
                ));
            }

            let deadline = Instant::now() + self.config.stream_timeout();
            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(STREAM_CHANNEL_CAP);
            let idle = Arc::clone(&self.idle);
            tokio::spawn(async move {
                let _permit = permit;
                let mut left = remaining;
                let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                let mut healthy = true;

                loop {
                    let max_chunk = match left {
                        Some(0) => break,
                        Some(r) => (r as usize).min(buf.len()),
                        None => buf.len(),
                    };
                    match tokio::time::timeout_at(deadline, file.read(&mut buf[..max_chunk])).await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            if let Some(ref mut r) = left {
                                *r = r.saturating_sub(n as u64);
                            }
                            if tx
                                .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                        Ok(Err(e)) => {
                            healthy = false;
                            let _ = tx.send(Err(e)).await;
                            break;
                        }
                        Err(_) => {
                            healthy = false;
                            let _ = tx
                                .send(Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "SFTP read stream timed out",
                                )))
                                .await;
                            break;
                        }
                    }
                }

                let close_ok = matches!(
                    tokio::time::timeout(SFTP_CLOSE_TIMEOUT, file.close()).await,
                    Ok(Ok(()))
                );
                if healthy && close_ok && !conn.ssh.is_closed() {
                    conn.last_used = Instant::now();
                    idle.lock().await.push_back(conn);
                }
            });

            let stream: OutboundByteStream =
                Box::pin(futures_util::stream::unfold(rx, |mut rx| async {
                    rx.recv().await.map(|item| (item, rx))
                }));

            return Ok(BackendStreamReadResult {
                status,
                content_length: remaining,
                content_range,
                content_type: None,
                etag: None,
                last_modified: modified_at,
                stream,
            });
        }
        unreachable!()
    }

    async fn write(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        data: Vec<u8>,
        opts: WriteOptions<'_>,
    ) -> Result<WriteFileResponse, HandlerError> {
        let len = data.len() as u64;
        let stream: OutboundByteStream =
            Box::pin(futures_util::stream::once(
                async move { Ok(Bytes::from(data)) },
            ));
        self.write_stream(source_id, vault, path, stream, Some(len), len, opts)
            .await
    }

    async fn write_stream(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
        mut body: OutboundByteStream,
        content_length: Option<u64>,
        max_bytes: u64,
        opts: WriteOptions<'_>,
    ) -> Result<WriteFileResponse, HandlerError> {
        let effective_max = content_length.map_or(max_bytes, |cl| cl.min(max_bytes));
        let mut opened: Option<(
            tokio::sync::OwnedSemaphorePermit,
            PooledSftpConn,
            String,
            Option<String>,
            russh_sftp::client::fs::File,
        )> = None;

        for attempt in 0..2 {
            let (permit, mut conn, reused) = self.acquire_conn(source_id, vault).await?;
            let prep_res: Result<(String, bool), SftpGuardError> = async {
                let canonical_root = self
                    .ensure_canonical_root(&mut conn)
                    .await
                    .map_err(SftpGuardError::Sftp)?;
                let remote = remote_for_root(&canonical_root, path);
                let leaf_exists = verify_and_prepare_parents(
                    &conn.sftp,
                    &canonical_root,
                    &remote,
                    opts.create_parents,
                )
                .await?;
                Ok((remote, leaf_exists))
            }
            .await;

            let (remote, leaf_exists) = match prep_res {
                Ok(pair) => pair,
                Err(err) => {
                    let transport = err.is_transport();
                    self.release_conn(conn, !transport).await;
                    if attempt == 0 && reused && transport {
                        continue;
                    }
                    return Err(err.into_handler_error());
                }
            };

            if opts.atomic && opts.if_not_exists && leaf_exists {
                self.release_conn(conn, true).await;
                return Err(HandlerError::new(
                    StatusCode::CONFLICT,
                    "already_exists",
                    "a file already exists at the destination path",
                ));
            }

            let tmp_path = opts.atomic.then(|| temp_sibling_path(&remote));
            let open_target = tmp_path.as_deref().unwrap_or(&remote);
            let flags = if opts.atomic || opts.if_not_exists {
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE
            } else {
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE
            };

            match conn.sftp.open_with_flags(open_target, flags).await {
                Ok(f) => {
                    opened = Some((permit, conn, remote, tmp_path, f));
                    break;
                }
                Err(e) => {
                    let transport = is_transport_error(&e);
                    self.release_conn(conn, !transport).await;
                    if attempt == 0 && reused && transport {
                        continue;
                    }
                    if opts.if_not_exists
                        && matches!(
                            e,
                            russh_sftp::client::error::Error::Status(ref st)
                                if st.status_code == SftpStatusCode::Failure
                        )
                    {
                        return Err(HandlerError::new(
                            StatusCode::CONFLICT,
                            "already_exists",
                            "a file already exists at the destination path",
                        ));
                    }
                    return Err(map_sftp_error(e));
                }
            }
        }

        let Some((_permit, conn, remote, tmp_path, mut file)) = opened else {
            unreachable!()
        };

        let deadline = Instant::now() + self.config.stream_timeout();
        let mut bytes_written: u64 = 0;
        let write_outcome: Result<(), HandlerError> = async {
            while let Some(chunk_res) = tokio::time::timeout_at(deadline, body.next())
                .await
                .map_err(|_| {
                    HandlerError::new(
                        StatusCode::GATEWAY_TIMEOUT,
                        "storage_timeout",
                        "SFTP upload stream timed out",
                    )
                })?
            {
                let chunk = chunk_res.map_err(|e| {
                    eprintln!("warning: failed reading SFTP upload stream: {e}");
                    HandlerError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_stream",
                        "failed reading upload stream",
                    )
                })?;
                if chunk.is_empty() {
                    continue;
                }
                bytes_written = bytes_written.saturating_add(chunk.len() as u64);
                if bytes_written > effective_max {
                    return Err(HandlerError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "write_limit_exceeded",
                        format!("upload exceeded allowed size ({effective_max} bytes)"),
                    ));
                }
                file.write_all(&chunk).await.map_err(|e| {
                    eprintln!("warning: failed writing SFTP file: {e}");
                    HandlerError::new(
                        StatusCode::BAD_GATEWAY,
                        "storage_error",
                        "failed writing SFTP file",
                    )
                })?;
            }
            file.flush().await.map_err(|e| {
                eprintln!("warning: failed flushing SFTP file: {e}");
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "storage_error",
                    "failed flushing SFTP file",
                )
            })?;
            Ok(())
        }
        .await;

        let close_ok = matches!(
            tokio::time::timeout(SFTP_CLOSE_TIMEOUT, file.close()).await,
            Ok(Ok(()))
        );
        if let Err(err) = write_outcome {
            if close_ok && let Some(ref tmp) = tmp_path {
                let _ = conn.sftp.remove_file(tmp).await;
            }
            self.release_conn(conn, close_ok).await;
            return Err(err);
        }

        if let Some(ref tmp) = tmp_path {
            let commit_res = atomic_commit_temp(&conn.sftp, tmp, &remote, opts.if_not_exists).await;
            self.release_conn(conn, close_ok).await;
            commit_res?;
        } else {
            self.release_conn(conn, close_ok).await;
        }

        Ok(WriteFileResponse {
            path: path.to_owned(),
            bytes_written: usize::try_from(bytes_written).unwrap_or(usize::MAX),
            etag: None,
        })
    }

    async fn move_file(
        &self,
        source_id: &str,
        vault: &Vault,
        from: &str,
        to: &str,
        opts: MoveOptions,
    ) -> Result<MoveFileResponse, HandlerError> {
        for attempt in 0..2 {
            let (_permit, mut conn, reused) = self.acquire_conn(source_id, vault).await?;
            let prep_res: Result<(String, String, bool), SftpGuardError> = async {
                let canonical_root = self
                    .ensure_canonical_root(&mut conn)
                    .await
                    .map_err(SftpGuardError::Sftp)?;
                let remote_from = remote_for_root(&canonical_root, from);
                let remote_to = remote_for_root(&canonical_root, to);
                // Confirm source exists and contains no symlink escapes before touching destination.
                let _ = verify_no_symlink_escape(&conn.sftp, &canonical_root, &remote_from, false)
                    .await?;
                let dest_exists = verify_and_prepare_parents(
                    &conn.sftp,
                    &canonical_root,
                    &remote_to,
                    opts.create_parents,
                )
                .await?;
                Ok((remote_from, remote_to, dest_exists))
            }
            .await;

            let (remote_from, remote_to, dest_exists) = match prep_res {
                Ok(triple) => triple,
                Err(err) => {
                    let transport = err.is_transport();
                    self.release_conn(conn, !transport).await;
                    if attempt == 0 && reused && transport {
                        continue;
                    }
                    return Err(err.into_handler_error());
                }
            };

            if !opts.overwrite && dest_exists {
                self.release_conn(conn, true).await;
                return Err(HandlerError::new(
                    StatusCode::CONFLICT,
                    "already_exists",
                    "destination file already exists",
                ));
            }

            let res = if opts.overwrite {
                match conn.sftp.posix_rename(&remote_from, &remote_to).await {
                    Ok(true) => Ok(()),
                    Ok(false) => conn.sftp.rename(&remote_from, &remote_to).await,
                    Err(_) => {
                        if dest_exists {
                            let _ = conn.sftp.remove_file(&remote_to).await;
                        }
                        conn.sftp.rename(&remote_from, &remote_to).await
                    }
                }
            } else {
                conn.sftp.rename(&remote_from, &remote_to).await
            };

            match res {
                Ok(()) => {
                    self.release_conn(conn, true).await;
                    return Ok(MoveFileResponse {
                        from: from.to_owned(),
                        to: to.to_owned(),
                        moved: true,
                    });
                }
                Err(e) => {
                    self.release_conn(conn, !is_transport_error(&e)).await;
                    return Err(map_sftp_error(e));
                }
            }
        }
        unreachable!()
    }

    async fn delete(
        &self,
        source_id: &str,
        vault: &Vault,
        path: &str,
    ) -> Result<DeleteFileResponse, HandlerError> {
        for attempt in 0..2 {
            let (_permit, mut conn, reused) = self.acquire_conn(source_id, vault).await?;
            let prep_res: Result<String, SftpGuardError> = async {
                let canonical_root = self
                    .ensure_canonical_root(&mut conn)
                    .await
                    .map_err(SftpGuardError::Sftp)?;
                let remote = remote_for_root(&canonical_root, path);
                let _ =
                    verify_no_symlink_escape(&conn.sftp, &canonical_root, &remote, false).await?;
                Ok(remote)
            }
            .await;

            let remote = match prep_res {
                Ok(r) => r,
                Err(err) => {
                    let transport = err.is_transport();
                    self.release_conn(conn, !transport).await;
                    if attempt == 0 && reused && transport {
                        continue;
                    }
                    return Err(err.into_handler_error());
                }
            };

            match conn.sftp.remove_file(&remote).await {
                Ok(()) => {
                    self.release_conn(conn, true).await;
                    return Ok(DeleteFileResponse {
                        path: path.to_owned(),
                        deleted: true,
                    });
                }
                Err(e) => {
                    let transport = is_transport_error(&e);
                    self.release_conn(conn, !transport).await;
                    if attempt == 0 && reused && transport {
                        continue;
                    }
                    return Err(map_sftp_error(e));
                }
            }
        }
        unreachable!()
    }

    async fn preflight(
        &self,
        source_id: &str,
        vault: &Vault,
    ) -> Result<serde_json::Value, HandlerError> {
        for attempt in 0..2 {
            let (_permit, mut conn, reused) = self.acquire_conn(source_id, vault).await?;
            let res = self.ensure_canonical_root(&mut conn).await;
            match res {
                Ok(_) => {
                    self.release_conn(conn, true).await;
                    let summary = if self.root_prefix.is_empty() {
                        format!("Connected to SFTP server `{}:{}`.", self.host, self.port)
                    } else {
                        format!(
                            "Connected to SFTP server `{}:{}` under `/{}`.",
                            self.host, self.port, self.root_prefix
                        )
                    };
                    return Ok(json!({
                        "ok": true,
                        "protocol": "sftp",
                        "summary": summary,
                    }));
                }
                Err(e) => {
                    let transport = is_transport_error(&e);
                    self.release_conn(conn, !transport).await;
                    if attempt == 0 && reused && transport {
                        continue;
                    }
                    return Err(map_sftp_error(e));
                }
            }
        }
        unreachable!()
    }
}

fn is_transport_error(err: &russh_sftp::client::error::Error) -> bool {
    !matches!(err, russh_sftp::client::error::Error::Status(_))
}

fn map_sftp_error(err: russh_sftp::client::error::Error) -> HandlerError {
    match err {
        russh_sftp::client::error::Error::Status(st) => match st.status_code {
            SftpStatusCode::NoSuchFile => HandlerError::new(
                StatusCode::NOT_FOUND,
                "file_not_found",
                "file or directory not found",
            ),
            SftpStatusCode::PermissionDenied => HandlerError::new(
                StatusCode::FORBIDDEN,
                "storage_access_denied",
                "permission denied by SFTP server",
            ),
            other => {
                eprintln!(
                    "warning: SFTP server returned error status {other:?}: {}",
                    st.error_message
                );
                HandlerError::new(
                    StatusCode::BAD_GATEWAY,
                    "storage_error",
                    "SFTP operation failed",
                )
            }
        },
        other => {
            eprintln!("warning: SFTP transport error: {other}");
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                "storage_error",
                "SFTP connection error",
            )
        }
    }
}
