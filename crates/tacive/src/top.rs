//! `tacive top`: live terminal dashboard (`ratatui` + `crossterm`) powered by
//! `/__admin/health`, `/__admin/sources/{id}`, and `/__admin/sources/*/live` WebSockets.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use clap::Args;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use futures_util::StreamExt;
use http::HeaderValue;
use ratatui::backend::CrosstermBackend;
#[cfg(test)]
use ratatui::backend::{Backend, TestBackend};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::{Frame, Terminal};
use tokio::sync::{Notify, mpsc};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::admin_client::AdminClient;

pub const MAX_LOG_ROWS: usize = 500;

#[derive(Args, Debug)]
pub struct TopArgs {
    /// Running tacive gateway URL (defaults to `TACIVE_URL` or `http://127.0.0.1:8080`).
    #[arg(long)]
    pub url: Option<String>,
    /// Admin bearer token (defaults to `TACIVE_ADMIN_TOKEN`).
    #[arg(long)]
    pub admin_token: Option<String>,
    /// Optional initial source filter (`*` for all sources).
    #[arg(short, long, default_value = "*")]
    pub source: String,
    /// Snapshot poll / live interval in milliseconds (250..=10000).
    #[arg(long, default_value_t = 1_000)]
    pub interval_ms: u64,
}

impl TopArgs {
    pub fn default_for_cli() -> Self {
        Self {
            url: None,
            admin_token: None,
            source: "*".to_owned(),
            interval_ms: 1_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    Sources,
    Logs,
}

#[derive(Debug, Clone, Default)]
pub struct HealthSummary {
    pub version: String,
    pub resolver: String,
    pub sources: usize,
    pub sidecars: usize,
    pub capacity_groups: usize,
    pub mcp_enabled: bool,
    pub mcp_calls: u64,
    pub mcp_errors: u64,
    pub mcp_last_tool: Option<String>,
    pub mcp_last_caller: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SourceRow {
    pub id: String,
    pub effective_limit: u32,
    pub remaining_slots: u32,
    pub queue_depth: u32,
    pub effective_rpm: Option<u32>,
    pub remaining_rpm: Option<u32>,
    pub requests: u64,
    pub errors: u64,
}

#[derive(Debug, Clone)]
pub struct LogRow {
    pub ts_ms: u64,
    pub source_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub total_ms: u64,
    pub is_mcp: bool,
    pub summary_badge: String,
    pub raw_json: String,
}

pub enum TopMsg {
    Key(KeyEvent),
    WsConnected,
    WsDisconnected(String),
    WsFrame(String),
    Backfill(Vec<serde_json::Value>),
    Polled {
        health: Option<HealthSummary>,
        rows: Vec<SourceRow>,
        error: Option<String>,
    },
    Banner(String),
}

pub enum TopAction {
    None,
    Quit,
    Refresh,
    Preflight(String),
    PurgeCache(String),
}

pub struct TopState {
    pub target_url: String,
    pub health: Option<HealthSummary>,
    pub sources: Vec<SourceRow>,
    pub selected_source_idx: usize,
    pub logs: VecDeque<LogRow>,
    pub selected_log_idx: usize,
    pub focus: FocusPane,
    pub inspect_open: bool,
    pub paused: bool,
    pub filter_mode: bool,
    pub filter_text: String,
    pub mcp_only: bool,
    pub ws_connected: bool,
    pub banner: String,
    initial_source: String,
    applied_initial_source: bool,
}

impl TopState {
    pub fn new(target_url: String, initial_source: String) -> Self {
        Self {
            target_url,
            health: None,
            sources: Vec::new(),
            selected_source_idx: 0,
            logs: VecDeque::with_capacity(MAX_LOG_ROWS),
            selected_log_idx: 0,
            focus: FocusPane::Sources,
            inspect_open: false,
            paused: false,
            filter_mode: false,
            filter_text: String::new(),
            mcp_only: false,
            ws_connected: false,
            banner: "Connecting to tacive runtime...".to_owned(),
            initial_source,
            applied_initial_source: false,
        }
    }

    /// Currently selected source ID (`None` means `* (all sources)` at index `0`).
    pub fn selected_source_id(&self) -> Option<&str> {
        if self.selected_source_idx == 0 {
            None
        } else {
            self.sources
                .get(self.selected_source_idx - 1)
                .map(|r| r.id.as_str())
        }
    }

    pub fn apply_poll(&mut self, health: Option<HealthSummary>, incoming: Vec<SourceRow>) {
        if let Some(h) = health {
            self.health = Some(h);
        }

        let prev_counts: BTreeMap<String, (u64, u64)> = self
            .sources
            .iter()
            .map(|r| (r.id.clone(), (r.requests, r.errors)))
            .collect();

        let prev_selected = self.selected_source_id().map(str::to_owned);
        self.sources = incoming
            .into_iter()
            .map(|mut row| {
                if let Some((reqs, errs)) = prev_counts.get(&row.id) {
                    row.requests = *reqs;
                    row.errors = *errs;
                }
                row
            })
            .collect();

        if !self.applied_initial_source && !self.sources.is_empty() {
            self.applied_initial_source = true;
            if self.initial_source != "*"
                && let Some(pos) = self
                    .sources
                    .iter()
                    .position(|r| r.id == self.initial_source)
            {
                self.selected_source_idx = pos + 1;
                return;
            }
        }

        if let Some(prev_id) = prev_selected {
            if let Some(pos) = self.sources.iter().position(|r| r.id == prev_id) {
                self.selected_source_idx = pos + 1;
            } else {
                self.selected_source_idx = 0;
            }
        } else {
            self.selected_source_idx = self.selected_source_idx.min(self.sources.len());
        }
    }

    pub fn apply_live_event(&mut self, raw: &str) {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
            return;
        };
        let kind = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match kind {
            "snapshot" => {
                let Some(sid) = val.get("sourceId").and_then(|v| v.as_str()) else {
                    return;
                };
                let Some(snap) = parse_snapshot(&val["snapshot"]) else {
                    return;
                };
                if let Some(row) = self.sources.iter_mut().find(|r| r.id == sid) {
                    row.effective_limit = snap.effective_limit;
                    row.remaining_slots = snap.remaining_slots;
                    row.queue_depth = snap.queue_depth;
                    row.effective_rpm = snap.effective_rpm;
                    row.remaining_rpm = None;
                } else {
                    self.sources.push(SourceRow {
                        id: sid.to_owned(),
                        effective_limit: snap.effective_limit,
                        remaining_slots: snap.remaining_slots,
                        queue_depth: snap.queue_depth,
                        effective_rpm: snap.effective_rpm,
                        remaining_rpm: None,
                        requests: 0,
                        errors: 0,
                    });
                }
            }
            "access_log" => {
                let entry = &val["entry"];
                let sid = entry["sourceId"].as_str().unwrap_or("").to_owned();
                let status = entry["status"].as_u64().unwrap_or(0) as u16;
                if let Some(row) = self.sources.iter_mut().find(|r| r.id == sid) {
                    row.requests = row.requests.saturating_add(1);
                    if status >= 400 {
                        row.errors = row.errors.saturating_add(1);
                    }
                }
                if self.paused {
                    return;
                }
                let log_row = log_row_from_entry(entry);
                if self.logs.len() >= MAX_LOG_ROWS {
                    self.logs.pop_back();
                }
                self.logs.push_front(log_row);
                let visible_len = self.filtered_logs().len();
                if self.selected_log_idx >= visible_len && visible_len > 0 {
                    self.selected_log_idx = visible_len - 1;
                }
            }
            "lagged" => {
                let skipped = val["skipped"].as_u64().unwrap_or(0);
                self.banner = format!("Live stream lagged ({skipped} events skipped)");
            }
            _ => {}
        }
    }

    /// Populate initial recent log rows fetched from `/__admin/logs/recent`
    /// (entries arrive newest-first; skip if live logs already arrived).
    pub fn ingest_backfill_logs(&mut self, entries: &[serde_json::Value]) {
        if !self.logs.is_empty() {
            return;
        }
        for entry in entries.iter().take(MAX_LOG_ROWS) {
            self.logs.push_back(log_row_from_entry(entry));
        }
        self.selected_log_idx = 0;
    }

    pub fn filtered_logs(&self) -> Vec<&LogRow> {
        let source_filter = self.selected_source_id();
        let query = self.filter_text.trim().to_ascii_lowercase();
        self.logs
            .iter()
            .filter(|row| {
                if self.mcp_only && !row.is_mcp {
                    return false;
                }
                if let Some(sid) = source_filter
                    && row.source_id != sid
                {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                row.source_id.to_ascii_lowercase().contains(&query)
                    || row.method.to_ascii_lowercase().contains(&query)
                    || row.path.to_ascii_lowercase().contains(&query)
                    || row.summary_badge.to_ascii_lowercase().contains(&query)
                    || row.status.to_string().contains(&query)
                    || row.raw_json.to_ascii_lowercase().contains(&query)
            })
            .collect()
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> TopAction {
        if key.kind != KeyEventKind::Press {
            return TopAction::None;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return TopAction::Quit;
        }

        if self.filter_mode {
            match key.code {
                KeyCode::Esc => {
                    self.filter_mode = false;
                    self.filter_text.clear();
                    self.selected_log_idx = 0;
                }
                KeyCode::Enter => {
                    self.filter_mode = false;
                }
                KeyCode::Backspace => {
                    self.filter_text.pop();
                    self.selected_log_idx = 0;
                }
                KeyCode::Char(ch) => {
                    self.filter_text.push(ch);
                    self.selected_log_idx = 0;
                }
                _ => {}
            }
            return TopAction::None;
        }

        match key.code {
            KeyCode::Char('q') => return TopAction::Quit,
            KeyCode::Tab => {
                self.focus = match self.focus {
                    FocusPane::Sources => FocusPane::Logs,
                    FocusPane::Logs => FocusPane::Sources,
                };
            }
            KeyCode::Up | KeyCode::Char('k') => match self.focus {
                FocusPane::Sources => {
                    self.selected_source_idx = self.selected_source_idx.saturating_sub(1);
                    self.selected_log_idx = 0;
                }
                FocusPane::Logs => {
                    self.selected_log_idx = self.selected_log_idx.saturating_sub(1);
                }
            },
            KeyCode::Down | KeyCode::Char('j') => match self.focus {
                FocusPane::Sources => {
                    if self.selected_source_idx < self.sources.len() {
                        self.selected_source_idx += 1;
                        self.selected_log_idx = 0;
                    }
                }
                FocusPane::Logs => {
                    let count = self.filtered_logs().len();
                    if self.selected_log_idx + 1 < count {
                        self.selected_log_idx += 1;
                    }
                }
            },
            KeyCode::Enter => {
                self.inspect_open = !self.inspect_open;
            }
            KeyCode::Char('/') => {
                self.filter_mode = true;
            }
            KeyCode::Esc => {
                if !self.filter_text.is_empty() {
                    self.filter_text.clear();
                    self.selected_log_idx = 0;
                } else if self.mcp_only {
                    self.mcp_only = false;
                    self.selected_log_idx = 0;
                    self.banner = "Showing all traffic".to_owned();
                } else if self.inspect_open {
                    self.inspect_open = false;
                }
            }
            KeyCode::Char('m') => {
                self.mcp_only = !self.mcp_only;
                self.selected_log_idx = 0;
                self.banner = if self.mcp_only {
                    "Filtering logs to MCP traffic only (press `m` or Esc to show all)".to_owned()
                } else {
                    "Showing all traffic".to_owned()
                };
            }
            KeyCode::Char(' ') => {
                self.paused = !self.paused;
                self.banner = if self.paused {
                    "Log tail paused (press Space to resume)".to_owned()
                } else {
                    "Log tail resumed".to_owned()
                };
            }
            KeyCode::Char('r') => {
                self.banner = "Refreshing snapshots...".to_owned();
                return TopAction::Refresh;
            }
            KeyCode::Char('p') => {
                if let Some(id) = self.selected_source_id() {
                    let owned = id.to_owned();
                    self.banner = format!("Running preflight on `{owned}`...");
                    return TopAction::Preflight(owned);
                }
                self.banner = "Select a specific source (left pane) to run preflight".to_owned();
            }
            KeyCode::Char('c') => {
                if let Some(id) = self.selected_source_id() {
                    let owned = id.to_owned();
                    self.banner = format!("Purging response cache on `{owned}`...");
                    return TopAction::PurgeCache(owned);
                }
                self.banner = "Select a specific source (left pane) to purge cache".to_owned();
            }
            _ => {}
        }

        TopAction::None
    }
}

struct SnapshotView {
    effective_limit: u32,
    remaining_slots: u32,
    queue_depth: u32,
    effective_rpm: Option<u32>,
}

fn parse_snapshot(val: &serde_json::Value) -> Option<SnapshotView> {
    let eff = val.get("effectiveLimit")?.as_u64()? as u32;
    let active = val.get("active").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let queue_depth = val.get("queueDepth").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let effective_rpm = val
        .get("effectiveRpm")
        .and_then(|v| v.as_u64())
        .map(|n| n as u32);
    Some(SnapshotView {
        effective_limit: eff,
        remaining_slots: eff.saturating_sub(active),
        queue_depth,
        effective_rpm,
    })
}

fn log_row_from_entry(entry: &serde_json::Value) -> LogRow {
    let status = entry["status"].as_u64().unwrap_or(0) as u16;
    let via_mcp = entry["attrs"].get("via").and_then(|v| v.as_str()) == Some("mcp");
    let is_mcp_kind = entry["requestKind"].as_str() == Some("mcp");
    LogRow {
        ts_ms: entry["tsMs"].as_u64().unwrap_or(0),
        source_id: entry["sourceId"].as_str().unwrap_or("").to_owned(),
        method: entry["method"].as_str().unwrap_or("").to_owned(),
        path: entry["path"].as_str().unwrap_or("").to_owned(),
        status,
        total_ms: entry["totalMs"].as_u64().unwrap_or(0),
        is_mcp: via_mcp || is_mcp_kind,
        summary_badge: build_summary_badge(entry),
        raw_json: serde_json::to_string_pretty(entry).unwrap_or_else(|_| entry.to_string()),
    }
}

fn build_summary_badge(entry: &serde_json::Value) -> String {
    let attrs = &entry["attrs"];
    let via_mcp = attrs.get("via").and_then(|v| v.as_str()) == Some("mcp");
    let caller_tool = attrs.get("mcpCallerTool").and_then(|v| v.as_str());
    let upstream_tool = attrs.get("mcpTool").and_then(|v| v.as_str());

    if let Some(err) = entry.get("error").and_then(|v| v.as_str()) {
        if let Some(ct) = caller_tool {
            return format!("{err} [{ct}]");
        }
        return if via_mcp {
            format!("{err} [mcp]")
        } else {
            err.to_owned()
        };
    }

    if let Some(ct) = caller_tool {
        return match upstream_tool {
            Some(ut) => format!("mcp:{ct}->{ut}"),
            None => format!("mcp:{ct}"),
        };
    }

    let suffix = if via_mcp { " [mcp]" } else { "" };
    if let Some(tool) = upstream_tool {
        return format!("tool:{tool}{suffix}");
    }
    if let Some(mcp_m) = attrs.get("mcpMethod").and_then(|v| v.as_str()) {
        return format!("{mcp_m}{suffix}");
    }
    if let Some(op) = attrs.get("dbSqlOp").and_then(|v| v.as_str()) {
        return format!("sql:{op}{suffix}");
    }
    if let Some(cache) = attrs.get("cacheStatus").and_then(|v| v.as_str()) {
        return format!("cache:{cache}{suffix}");
    }
    if let Some(seat) = attrs.get("capacitySeat").and_then(|v| v.as_str()) {
        return format!("cap:{seat}{suffix}");
    }
    if via_mcp {
        return "mcp".to_owned();
    }
    String::new()
}

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl TerminalGuard {
    fn enter() -> anyhow::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

pub async fn run_top(args: TopArgs) -> anyhow::Result<()> {
    let admin = AdminClient::from_args(args.url.as_deref(), args.admin_token.as_deref())?;
    let interval_ms = args.interval_ms.clamp(250, 10_000);

    let (tx, mut rx) = mpsc::channel::<TopMsg>(256);
    let refresh_notify = Arc::new(Notify::new());

    // Spawn WS live event reader
    let ws_admin = admin.clone();
    let ws_tx = tx.clone();
    tokio::spawn(async move {
        run_ws_loop(ws_admin, interval_ms, ws_tx).await;
    });

    // Spawn one-shot recent log backfill so `tacive top` starts populated
    let backfill_admin = admin.clone();
    let backfill_tx = tx.clone();
    tokio::spawn(async move {
        if let Ok(val) = backfill_admin
            .get_json("/__admin/logs/recent?limit=200")
            .await
            && let Some(entries) = val.get("entries").and_then(|v| v.as_array())
        {
            let _ = backfill_tx.send(TopMsg::Backfill(entries.clone())).await;
        }
    });

    // Spawn periodic poller (health + source Governor snapshots)
    let poll_admin = admin.clone();
    let poll_tx = tx.clone();
    let poll_notify = Arc::clone(&refresh_notify);
    tokio::spawn(async move {
        run_poll_loop(poll_admin, interval_ms, poll_notify, poll_tx).await;
    });

    // Dedicated OS thread for non-blocking keyboard input reading
    let key_tx = tx.clone();
    std::thread::spawn(move || {
        loop {
            match event::poll(Duration::from_millis(100)) {
                Ok(true) => {
                    if let Ok(Event::Key(key)) = event::read()
                        && key_tx.blocking_send(TopMsg::Key(key)).is_err()
                    {
                        break;
                    }
                }
                Ok(false) => {
                    if key_tx.is_closed() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut term = TerminalGuard::enter()?;
    let mut state = TopState::new(admin.base_url().to_owned(), args.source);

    term.terminal.draw(|f| render_ui(f, &state))?;

    while let Some(msg) = rx.recv().await {
        match msg {
            TopMsg::Key(key) => match state.handle_key(key) {
                TopAction::Quit => break,
                TopAction::Refresh => {
                    refresh_notify.notify_one();
                }
                TopAction::Preflight(sid) => {
                    let act_admin = admin.clone();
                    let act_tx = tx.clone();
                    tokio::spawn(async move {
                        let msg = match act_admin
                            .post_json(
                                &format!("/__admin/sources/{sid}/actions/preflight"),
                                &serde_json::json!({}),
                            )
                            .await
                        {
                            Ok(val) => format!("Preflight `{sid}`: {val}"),
                            Err(err) => format!("Preflight `{sid}` failed: {err}"),
                        };
                        let _ = act_tx.send(TopMsg::Banner(msg)).await;
                    });
                }
                TopAction::PurgeCache(sid) => {
                    let act_admin = admin.clone();
                    let act_tx = tx.clone();
                    tokio::spawn(async move {
                        let msg = match act_admin
                            .delete_json(&format!("/__admin/sources/{sid}/cache"))
                            .await
                        {
                            Ok(_) => format!("Purged response cache for `{sid}`"),
                            Err(err) => format!("Cache purge `{sid}` failed: {err}"),
                        };
                        let _ = act_tx.send(TopMsg::Banner(msg)).await;
                    });
                }
                TopAction::None => {}
            },
            TopMsg::WsConnected => {
                state.ws_connected = true;
                state.banner = "Connected to live WebSocket telemetry stream".to_owned();
            }
            TopMsg::WsDisconnected(reason) => {
                state.ws_connected = false;
                state.banner = format!("WS disconnected ({reason}); reconnecting...");
            }
            TopMsg::WsFrame(text) => {
                state.apply_live_event(&text);
            }
            TopMsg::Backfill(entries) => {
                state.ingest_backfill_logs(&entries);
            }
            TopMsg::Polled {
                health,
                rows,
                error,
            } => {
                state.apply_poll(health, rows);
                if let Some(err) = error {
                    state.banner = err;
                }
            }
            TopMsg::Banner(msg) => {
                state.banner = msg;
            }
        }

        // Drain any burst of queued frames before repainting for snappy rendering
        while let Ok(next_msg) = rx.try_recv() {
            match next_msg {
                TopMsg::Key(key) => {
                    if matches!(state.handle_key(key), TopAction::Quit) {
                        return Ok(());
                    }
                }
                TopMsg::WsFrame(text) => state.apply_live_event(&text),
                TopMsg::Backfill(entries) => state.ingest_backfill_logs(&entries),
                TopMsg::Banner(msg) => state.banner = msg,
                TopMsg::WsConnected => state.ws_connected = true,
                TopMsg::WsDisconnected(reason) => {
                    state.ws_connected = false;
                    state.banner = format!("WS disconnected ({reason}); reconnecting...");
                }
                TopMsg::Polled {
                    health,
                    rows,
                    error,
                } => {
                    state.apply_poll(health, rows);
                    if let Some(err) = error {
                        state.banner = err;
                    }
                }
            }
        }

        term.terminal.draw(|f| render_ui(f, &state))?;
    }

    Ok(())
}

async fn run_ws_loop(admin: AdminClient, interval_ms: u64, tx: mpsc::Sender<TopMsg>) {
    let path = format!("/__admin/sources/*/live?interval_ms={interval_ms}");
    let url = admin.ws_url(&path);

    loop {
        let Ok(mut ws_req) = url.as_str().into_client_request() else {
            let _ = tx
                .send(TopMsg::WsDisconnected("invalid WS URL".to_owned()))
                .await;
            return;
        };
        if let Ok(hdr) = HeaderValue::from_str(&format!("Bearer {}", admin.token())) {
            ws_req
                .headers_mut()
                .insert(http::header::AUTHORIZATION, hdr);
        }

        match tokio_tungstenite::connect_async(ws_req).await {
            Ok((mut ws, _)) => {
                if tx.send(TopMsg::WsConnected).await.is_err() {
                    return;
                }
                while let Some(item) = ws.next().await {
                    match item {
                        Ok(WsMessage::Text(txt)) => {
                            if tx.send(TopMsg::WsFrame(txt.to_string())).await.is_err() {
                                return;
                            }
                        }
                        Ok(WsMessage::Close(_)) => break,
                        Ok(_) => {}
                        Err(err) => {
                            let _ = tx.send(TopMsg::WsDisconnected(err.to_string())).await;
                            break;
                        }
                    }
                }
            }
            Err(err) => {
                if tx
                    .send(TopMsg::WsDisconnected(err.to_string()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(1_500)).await;
    }
}

async fn run_poll_loop(
    admin: AdminClient,
    interval_ms: u64,
    refresh: Arc<Notify>,
    tx: mpsc::Sender<TopMsg>,
) {
    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = refresh.notified() => {}
        }

        let health = admin.get_json("/__admin/health").await.ok().map(|v| {
            let mcp = &v["mcp"];
            HealthSummary {
                version: v["version"].as_str().unwrap_or("?").to_owned(),
                resolver: v["resolver"].as_str().unwrap_or("?").to_owned(),
                sources: v["sources"].as_u64().unwrap_or(0) as usize,
                sidecars: v["sidecars"].as_u64().unwrap_or(0) as usize,
                capacity_groups: v["capacityGroups"].as_u64().unwrap_or(0) as usize,
                mcp_enabled: mcp["enabled"].as_bool().unwrap_or(false),
                mcp_calls: mcp["calls"].as_u64().unwrap_or(0),
                mcp_errors: mcp["errors"].as_u64().unwrap_or(0),
                mcp_last_tool: mcp["lastTool"].as_str().map(str::to_owned),
                mcp_last_caller: mcp["lastCaller"].as_str().map(str::to_owned),
            }
        });

        let mut rows = Vec::new();
        let mut poll_error = None;

        match admin.get_json("/__admin/sources").await {
            Ok(list_val) => {
                if let Some(ids) = list_val["sources"].as_array() {
                    for id_val in ids {
                        let Some(id) = id_val.as_str() else {
                            continue;
                        };
                        if let Ok(snap_resp) =
                            admin.get_json(&format!("/__admin/sources/{id}")).await
                            && let Some(snap) = parse_snapshot(&snap_resp["snapshot"])
                        {
                            rows.push(SourceRow {
                                id: id.to_owned(),
                                effective_limit: snap.effective_limit,
                                remaining_slots: snap.remaining_slots,
                                queue_depth: snap.queue_depth,
                                effective_rpm: snap.effective_rpm,
                                remaining_rpm: None,
                                requests: 0,
                                errors: 0,
                            });
                        }
                    }
                }
            }
            Err(err) => {
                poll_error = Some(format!("Poll error: {err}"));
            }
        }

        if tx
            .send(TopMsg::Polled {
                health,
                rows,
                error: poll_error,
            })
            .await
            .is_err()
        {
            return;
        }
    }
}

pub fn render_ui(frame: &mut Frame<'_>, state: &TopState) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(frame.area());

    render_header(frame, root[0], state);
    render_body(frame, root[1], state);
    render_footer(frame, root[2], state);
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &TopState) {
    let status_span = if state.ws_connected {
        Span::styled(
            " ● LIVE ",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " ○ RECONNECTING ",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    };

    let mut line1 = vec![
        Span::styled(
            "◆ tacive top ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(&state.target_url),
        status_span,
    ];
    if state.mcp_only {
        line1.push(Span::styled(
            " [MCP ONLY]",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if state.paused {
        line1.push(Span::styled(
            " [PAUSED]",
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let mut line2 = Vec::new();
    if let Some(h) = &state.health {
        line2.push(Span::styled(
            format!(
                "v{} · {} · {} src · {} sc · {} grp",
                h.version, h.resolver, h.sources, h.sidecars, h.capacity_groups
            ),
            Style::default().fg(Color::Gray),
        ));
        line2.push(Span::styled("  │  ", Style::default().fg(Color::DarkGray)));
        if h.mcp_enabled {
            let err_part = if h.mcp_errors > 0 {
                format!(", {}e", h.mcp_errors)
            } else {
                String::new()
            };
            let last_part = match (&h.mcp_last_tool, &h.mcp_last_caller) {
                (Some(tool), Some(caller)) => format!(" · {tool}@{caller}"),
                (Some(tool), None) => format!(" · {tool}"),
                _ => String::new(),
            };
            line2.push(Span::styled(
                format!("MCP /mcp · {} calls{err_part}{last_part}", h.mcp_calls),
                Style::default().fg(Color::Cyan),
            ));
        } else {
            line2.push(Span::styled(
                "MCP off",
                Style::default().fg(Color::DarkGray),
            ));
        }
    } else {
        line2.push(Span::styled(
            "Polling runtime health...",
            Style::default().fg(Color::DarkGray),
        ));
    }

    let hdr = Paragraph::new(vec![Line::from(line1), Line::from(line2)])
        .block(Block::default().borders(Borders::ALL).title("Runtime"));
    frame.render_widget(hdr, area);
}

fn render_body(frame: &mut Frame<'_>, area: Rect, state: &TopState) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(34), Constraint::Percentage(66)])
        .split(area);

    render_sources_pane(frame, panes[0], state);

    if state.inspect_open {
        let right_split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(6), Constraint::Length(12)])
            .split(panes[1]);
        render_logs_pane(frame, right_split[0], state);
        render_inspector_pane(frame, right_split[1], state);
    } else {
        render_logs_pane(frame, panes[1], state);
    }
}

fn render_sources_pane(frame: &mut Frame<'_>, area: Rect, state: &TopState) {
    let border_style = if state.focus == FocusPane::Sources {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let mut rows = Vec::with_capacity(state.sources.len() + 1);
    let total_reqs: u64 = state.sources.iter().map(|s| s.requests).sum();
    rows.push(Row::new(vec![
        Cell::from("* (all)"),
        Cell::from("-"),
        Cell::from("-"),
        Cell::from(total_reqs.to_string()),
    ]));

    for s in &state.sources {
        let slots = format!("{}/{}", s.remaining_slots, s.effective_limit);
        let rpm = match (s.remaining_rpm, s.effective_rpm) {
            (Some(rem), Some(eff)) => format!("{rem}/{eff}"),
            (None, Some(eff)) => format!("{eff}"),
            _ => "-".to_owned(),
        };
        let req_err = if s.errors > 0 {
            format!("{} ({}e)", s.requests, s.errors)
        } else {
            s.requests.to_string()
        };
        rows.push(Row::new(vec![
            Cell::from(s.id.clone()),
            Cell::from(format!("{slots} q{}", s.queue_depth)),
            Cell::from(rpm),
            Cell::from(req_err),
        ]));
    }

    let table = Table::new(
        rows,
        [
            Constraint::Min(10),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(8),
        ],
    )
    .header(
        Row::new(["Source", "Slots/Q", "RPM", "Req"]).style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(border_style)
            .title("Sources & Governor"),
    )
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );

    let mut tbl_state = TableState::default();
    tbl_state.select(Some(state.selected_source_idx));
    frame.render_stateful_widget(table, area, &mut tbl_state);
}

fn render_logs_pane(frame: &mut Frame<'_>, area: Rect, state: &TopState) {
    let border_style = if state.focus == FocusPane::Logs {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let visible = state.filtered_logs();
    let rows: Vec<Row<'_>> = visible
        .iter()
        .map(|l| {
            let status_style = match l.status {
                200..=299 => Style::default().fg(Color::Green),
                401 | 403 => Style::default().fg(Color::Yellow),
                429 => Style::default().fg(Color::Magenta),
                500..=599 => Style::default().fg(Color::Red),
                _ => Style::default().fg(Color::White),
            };
            let badge_style = if l.summary_badge.contains("HIT") || l.is_mcp && l.status < 400 {
                Style::default().fg(Color::Cyan)
            } else if l.status >= 400 {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default().fg(Color::Gray)
            };

            Row::new(vec![
                Cell::from(format_utc_hms(l.ts_ms)).style(Style::default().fg(Color::DarkGray)),
                Cell::from(format!("{}", l.status)).style(status_style),
                Cell::from(l.source_id.clone()),
                Cell::from(format!("{} {}", l.method, l.path)),
                Cell::from(format!("{}ms", l.total_ms)),
                Cell::from(l.summary_badge.clone()).style(badge_style),
            ])
        })
        .collect();

    let scope = state.selected_source_id().unwrap_or("*");
    let title = if state.filter_text.is_empty() {
        format!("Live Access Logs [{scope}] ({})", visible.len())
    } else {
        format!(
            "Live Access Logs [{scope}] filter=`{}` ({})",
            state.filter_text,
            visible.len()
        )
    };

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(4),
            Constraint::Length(14),
            Constraint::Min(18),
            Constraint::Length(7),
            Constraint::Length(16),
        ],
    )
    .header(
        Row::new(["UTC", "St", "Source", "Request", "Dur", "Detail"]).style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(border_style)
            .title(title),
    )
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );

    let mut tbl_state = TableState::default();
    if !visible.is_empty() {
        tbl_state.select(Some(state.selected_log_idx.min(visible.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut tbl_state);
}

fn format_utc_hms(ts_ms: u64) -> String {
    let day_secs = (ts_ms / 1_000) % 86_400;
    let h = day_secs / 3_600;
    let m = (day_secs % 3_600) / 60;
    let s = day_secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn render_inspector_pane(frame: &mut Frame<'_>, area: Rect, state: &TopState) {
    let visible = state.filtered_logs();
    let content = visible
        .get(state.selected_log_idx)
        .map_or("No log entry selected".to_owned(), |r| r.raw_json.clone());

    let p = Paragraph::new(content).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan))
            .title("Log Entry Inspector (Enter/Esc to close)"),
    );
    frame.render_widget(p, area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &TopState) {
    let lines = if state.filter_mode {
        vec![
            Line::from(vec![
                Span::styled("Filter: ", Style::default().fg(Color::Cyan)),
                Span::raw(&state.filter_text),
                Span::styled("_", Style::default().fg(Color::Yellow)),
            ]),
            Line::from(Span::styled(
                "Type to filter logs | Enter: apply | Esc: clear filter",
                Style::default().fg(Color::Gray),
            )),
        ]
    } else {
        vec![
            Line::from(Span::styled(
                &state.banner,
                Style::default().fg(Color::White),
            )),
            Line::from(Span::styled(
                "Tab: pane  ↑↓/jk: move  Enter: inspect  /: filter  m:mcp  Space: pause  r: refresh  p: preflight  c: purge cache  q: quit",
                Style::default().fg(Color::DarkGray),
            )),
        ]
    };

    frame.render_widget(Paragraph::new(lines), area);
}

/// Test helper rendering [`TopState`] against an in-memory [`TestBackend`].
#[cfg(test)]
fn render_with_backend<B: Backend>(terminal: &mut Terminal<B>, state: &TopState) {
    terminal.draw(|f| render_ui(f, state)).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_state_ingests_ws_frames_caps_ring_buffer_and_filters() {
        let mut st = TopState::new("http://127.0.0.1:8080".to_owned(), "*".to_owned());
        st.apply_poll(
            Some(HealthSummary {
                version: "0.1.0".into(),
                resolver: "path".into(),
                sources: 2,
                sidecars: 0,
                capacity_groups: 0,
                mcp_enabled: true,
                mcp_calls: 4,
                mcp_errors: 1,
                mcp_last_tool: Some("source_read_request".into()),
                mcp_last_caller: Some("mcp-token".into()),
            }),
            vec![
                SourceRow {
                    id: "httpbin".into(),
                    effective_limit: 5,
                    remaining_slots: 5,
                    queue_depth: 0,
                    effective_rpm: None,
                    remaining_rpm: None,
                    requests: 0,
                    errors: 0,
                },
                SourceRow {
                    id: "mcp-prod".into(),
                    effective_limit: 3,
                    remaining_slots: 2,
                    queue_depth: 1,
                    effective_rpm: Some(60),
                    remaining_rpm: Some(59),
                    requests: 0,
                    errors: 0,
                },
            ],
        );

        for i in 0..(MAX_LOG_ROWS + 25) {
            let sid = if i % 2 == 0 { "httpbin" } else { "mcp-prod" };
            let frame = serde_json::json!({
                "type": "access_log",
                "entry": {
                    "tsMs": 1000 + i as u64,
                    "sourceId": sid,
                    "requestKind": if sid == "httpbin" { "proxy" } else { "mcp" },
                    "method": "GET",
                    "path": format!("/item/{i}"),
                    "status": if i % 5 == 0 { 403 } else { 200 },
                    "error": if i % 5 == 0 { Some("policy_denied") } else { None::<&str> },
                    "totalMs": 3,
                    "attrs": { "mcpTool": "list_repos" }
                }
            })
            .to_string();
            st.apply_live_event(&frame);
        }

        assert_eq!(st.logs.len(), MAX_LOG_ROWS);

        // Selecting source index 2 (`mcp-prod`) filters logs to `mcp-prod` only.
        st.selected_source_idx = 2;
        let filtered = st.filtered_logs();
        assert!(!filtered.is_empty());
        assert!(filtered.iter().all(|r| r.source_id == "mcp-prod"));

        // Text filter narrows by error badge/path cleanly.
        st.filter_text = "policy_denied".to_owned();
        let errs = st.filtered_logs();
        assert!(!errs.is_empty());
        assert!(errs.iter().all(|r| r.status == 403));

        // Reset and test `m` MCP-only toggle + caller-tool badge attribution.
        st.selected_source_idx = 0;
        st.filter_text.clear();
        st.apply_live_event(
            &serde_json::json!({
                "type": "access_log",
                "entry": {
                    "tsMs": 9999,
                    "sourceId": "httpbin",
                    "requestKind": "proxy",
                    "method": "GET",
                    "path": "/get",
                    "status": 200,
                    "totalMs": 4,
                    "attrs": { "via": "mcp", "mcpCallerTool": "source_read_request" }
                }
            })
            .to_string(),
        );
        assert_eq!(st.logs[0].summary_badge, "mcp:source_read_request");
        assert!(st.logs[0].is_mcp);

        st.handle_key(KeyEvent::from(KeyCode::Char('m')));
        assert!(st.mcp_only);
        let mcp_rows = st.filtered_logs();
        assert!(!mcp_rows.is_empty());
        assert!(mcp_rows.iter().all(|r| r.is_mcp));
        assert!(mcp_rows.iter().any(|r| r.source_id == "httpbin"));
    }

    #[test]
    fn top_ui_renders_cleanly_on_test_backend() {
        let mut st = TopState::new("http://127.0.0.1:8080".to_owned(), "*".to_owned());
        st.ws_connected = true;
        st.apply_poll(
            Some(HealthSummary {
                version: "0.1.0".into(),
                resolver: "path".into(),
                sources: 1,
                sidecars: 1,
                capacity_groups: 1,
                mcp_enabled: true,
                mcp_calls: 3,
                mcp_errors: 0,
                mcp_last_tool: Some("source_read_request".into()),
                mcp_last_caller: Some("mcp-token".into()),
            }),
            vec![SourceRow {
                id: "httpbin".into(),
                effective_limit: 10,
                remaining_slots: 8,
                queue_depth: 0,
                effective_rpm: Some(120),
                remaining_rpm: Some(118),
                requests: 12,
                errors: 1,
            }],
        );
        st.apply_live_event(
            &serde_json::json!({
                "type": "access_log",
                "entry": {
                    "tsMs": 1234,
                    "sourceId": "httpbin",
                    "requestKind": "proxy",
                    "method": "GET",
                    "path": "/get",
                    "status": 200,
                    "totalMs": 2,
                    "attrs": { "cacheStatus": "HIT" }
                }
            })
            .to_string(),
        );

        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        render_with_backend(&mut terminal, &st);

        st.inspect_open = true;
        render_with_backend(&mut terminal, &st);
    }
}
