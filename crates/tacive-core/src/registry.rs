//! Hot-swappable source registry backed by [`arc_swap::ArcSwap`].

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use http::StatusCode;
use tacive_sdk::{
    AdmitOptions, CachedResponse, CallerIdentity, CapacityCoordinator, CapacitySeatKind, Handler,
    HandlerError, HttpHooks, OAuthConnectSpec, OriginRoute, PolicyDecision, PolicyInput,
    QueryCancelForwarder, ResponseCache, RuntimeHandle, SlotGuard, SourceCapacityConfig,
};

use crate::auth::AuthConfig;
use crate::governor::GovernorHandle;
use crate::handlers::HttpHandler;
use crate::policy::{CompiledPolicy, evaluate_token_allow_only};
use crate::vault::Vault;

/// Live runtime entry for one configured source.
pub struct SourceEntry {
    pub id: String,
    pub handler: Arc<dyn Handler>,
    pub config: Arc<serde_json::Value>,
    pub governor: GovernorHandle,
    pub auth: AuthConfig,
    pub enforces_method_scopes: bool,
    pub policy: Option<Arc<CompiledPolicy>>,
    pub vault: Arc<Vault>,
    pub connector_slug: Option<String>,
    pub oauth_connect: Option<OAuthConnectSpec>,
    pub retry_max: u8,
    pub http_hooks: Option<Arc<dyn HttpHooks>>,
    pub cache_max_ttl_secs: u64,
    pub response_cache: Arc<dyn ResponseCache>,
    pub capacity: Option<SourceCapacityConfig>,
    pub capacity_coordinator: Arc<dyn CapacityCoordinator>,
    pub query_cancel_forwarder: Option<Arc<dyn QueryCancelForwarder>>,
}

impl SourceEntry {
    /// Attach an optional cross-node query cancel forwarder for distributed DB/sidecar sources.
    pub fn with_query_cancel_forwarder(mut self, forwarder: Arc<dyn QueryCancelForwarder>) -> Self {
        self.query_cancel_forwarder = Some(forwarder);
        self
    }
    /// Clone this source entry with new pinned origins (e.g. from
    /// [`tacive_sdk::Connector::on_connected`]), keeping the live `GovernorHandle`, auth,
    /// policy, vault, and hooks intact.
    pub fn with_patched_origins(
        &self,
        http_client: reqwest::Client,
        origins: Vec<OriginRoute>,
    ) -> anyhow::Result<Self> {
        let handler: Arc<dyn Handler> = Arc::new(HttpHandler::new(
            http_client,
            origins,
            self.retry_max,
            self.http_hooks.clone(),
        )?);
        let enforces_method_scopes = handler.manifest().enforces_method_scopes;
        Ok(Self {
            id: self.id.clone(),
            handler,
            config: Arc::clone(&self.config),
            governor: self.governor.clone(),
            auth: self.auth.clone(),
            enforces_method_scopes,
            policy: self.policy.clone(),
            vault: Arc::clone(&self.vault),
            connector_slug: self.connector_slug.clone(),
            oauth_connect: self.oauth_connect.clone(),
            retry_max: self.retry_max,
            http_hooks: self.http_hooks.clone(),
            cache_max_ttl_secs: self.cache_max_ttl_secs,
            response_cache: Arc::clone(&self.response_cache),
            capacity: self.capacity.clone(),
            capacity_coordinator: Arc::clone(&self.capacity_coordinator),
            query_cancel_forwarder: self.query_cancel_forwarder.clone(),
        })
    }

    pub fn runtime_for_request(
        self: &Arc<Self>,
        caller: CallerIdentity,
        log_attrs: Arc<std::sync::Mutex<serde_json::Map<String, serde_json::Value>>>,
    ) -> Arc<dyn RuntimeHandle> {
        Arc::new(SourceRuntimeHandle {
            entry: Arc::clone(self),
            caller,
            log_attrs,
        })
    }
}

struct SourceRuntimeHandle {
    entry: Arc<SourceEntry>,
    caller: CallerIdentity,
    log_attrs: Arc<std::sync::Mutex<serde_json::Map<String, serde_json::Value>>>,
}

#[async_trait]
impl RuntimeHandle for SourceRuntimeHandle {
    async fn admit(
        &self,
        token_id: Option<&str>,
        opts: AdmitOptions,
    ) -> Result<SlotGuard, HandlerError> {
        let guard = self.entry.governor.admit(token_id, opts).await?;
        let Some(cap_cfg) = &self.entry.capacity else {
            return Ok(guard);
        };
        let cap_opts = AdmitOptions {
            no_queue: opts.no_queue,
            queue_timeout_ms: opts
                .queue_timeout_ms
                .map(|t| t.saturating_sub(guard.queued_ms).max(1)),
        };
        let permit = self
            .entry
            .capacity_coordinator
            .acquire(&cap_cfg.group, &self.entry.id, cap_opts)
            .await?;
        self.record_log_attr(
            "capacityGroup",
            serde_json::Value::String(cap_cfg.group.clone()),
        );
        let seat = match permit.seat_kind {
            CapacitySeatKind::Floor => "floor",
            CapacitySeatKind::Float => "float",
        };
        self.record_log_attr("capacitySeat", serde_json::Value::String(seat.to_owned()));
        Ok(guard.with_capacity_permit(permit))
    }

    async fn secret_raw(&self) -> Result<Option<serde_json::Value>, HandlerError> {
        self.entry.vault.get_secret(&self.entry.id).await
    }

    async fn oauth2_token(&self, subject: Option<&str>) -> Result<String, HandlerError> {
        self.entry.vault.oauth2_token(&self.entry.id, subject).await
    }

    async fn invalidate_oauth2_token(&self, subject: Option<&str>) -> bool {
        self.entry
            .vault
            .invalidate_oauth2_token(&self.entry.id, subject)
            .await
    }

    fn policy_needs_attr_prefix(&self, prefix: &str) -> bool {
        self.entry
            .policy
            .as_ref()
            .is_some_and(|p| p.needs_attr_prefix(prefix))
    }

    fn evaluate_policy(
        &self,
        input: &PolicyInput,
        deferred_attr_prefix: Option<&str>,
    ) -> PolicyDecision {
        match &self.entry.policy {
            Some(policy) => {
                policy.evaluate_with_deferred(&self.caller, input, deferred_attr_prefix)
            }
            None => evaluate_token_allow_only(&self.caller, input),
        }
    }

    fn check_policy(&self, input: &PolicyInput) -> Result<PolicyDecision, HandlerError> {
        let decision = self.evaluate_policy(input, None);
        if decision.effect != "no_policy" {
            self.record_log_attr(
                "policyEffect",
                serde_json::Value::String(decision.effect.clone()),
            );
            if let Some(stmt) = decision
                .matched_description
                .as_ref()
                .or(decision.matched_statement_id.as_ref())
            {
                self.record_log_attr("policyStatement", serde_json::Value::String(stmt.clone()));
            }
        }
        if !decision.allowed {
            return Err(HandlerError::new(
                StatusCode::FORBIDDEN,
                "policy_denied",
                decision.reason,
            ));
        }
        Ok(decision)
    }

    fn record_log_attr(&self, key: &'static str, value: serde_json::Value) {
        if let Ok(mut map) = self.log_attrs.lock() {
            map.insert(key.to_owned(), value);
        }
    }

    fn cache_max_ttl_secs(&self) -> u64 {
        self.entry.cache_max_ttl_secs
    }

    async fn cache_get(&self, key: &str) -> Option<CachedResponse> {
        self.entry.response_cache.get(&self.entry.id, key).await
    }

    async fn cache_put(&self, key: &str, entry: CachedResponse) {
        self.entry
            .response_cache
            .put(&self.entry.id, key, entry)
            .await;
    }

    async fn forward_cancel(
        &self,
        caller_owner: &str,
        query_id: &str,
    ) -> Result<bool, HandlerError> {
        let Some(forwarder) = &self.entry.query_cancel_forwarder else {
            return Ok(false);
        };
        forwarder
            .forward_cancel(&self.entry.id, caller_owner, query_id)
            .await
    }
}

/// Lock-free read-path source map (`ArcSwap`), supporting live updates
/// without restarting active governors or dropping in-flight streams.
#[derive(Default)]
pub struct SourceRegistry {
    inner: ArcSwap<HashMap<String, Arc<SourceEntry>>>,
}

impl SourceRegistry {
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    pub fn get(&self, id: &str) -> Option<Arc<SourceEntry>> {
        self.inner.load().get(id).cloned()
    }

    pub fn upsert(&self, entry: Arc<SourceEntry>) {
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(entry.id.clone(), Arc::clone(&entry));
            next
        });
    }

    pub fn remove(&self, id: &str) -> Option<Arc<SourceEntry>> {
        let mut removed = None;
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            removed = next.remove(id);
            next
        });
        removed
    }

    pub fn ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.inner.load().keys().cloned().collect();
        ids.sort();
        ids
    }
}

pub use crate::logs::{MemoryAccessLogSink, StderrAccessLogSink, StdoutAccessLogSink};
pub use tacive_sdk::{AccessLogEntry, AccessLogSink};
