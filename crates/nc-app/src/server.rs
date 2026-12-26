//! Local HTTP query server (`axum` on `127.0.0.1` only).

use crate::ncb1::{MAX_BUCKETS_PER_FRAME, NCB1_FLAG_LIVE_EDGE, RES_1S_US, encode_ncb1};
use crate::ncp1::{MAX_PACKETS_PER_FRAME, encode_ncp1};
use crate::pcap_export::{
    MAX_EXPORT_BYTES, MAX_EXPORT_PACKETS, PCAP_GLOBAL_HEADER_LEN, append_synthetic_pcap_record,
    encode_pcap_global_header, synthetic_record_byte_len,
};
use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, RawQuery, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use nc_engine::detect::{IncidentKind, IncidentRecord};
use nc_engine::filter::{FilterAst, FilterClause};
use nc_engine::flow::FlowSummary;
use nc_engine::flow_store::FlowSort;
use nc_engine::pipeline::StoreSnapshot;
use nc_engine::rollup::{AggBucket, RESOLUTIONS_US};
use nc_engine::store::StoreError;
use nc_parse::{IgnoredProto, ParseError, TruncatedAt};
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;
use tokio_util::io::ReaderStream;
use tokio_util::sync::CancellationToken;
use tower_http::services::{ServeDir, ServeFile};

pub mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded_ui.rs"));
}

#[derive(Debug, Clone)]
pub enum UiSource {
    Embedded,
    Dir(PathBuf),
    ApiOnly,
}

const MAX_CONCURRENT_DISK_QUERIES: usize = 8;
const DISK_SEM_TIMEOUT_MS: u64 = 500;
const DEFAULT_PX: u32 = 1_200;
const DEFAULT_FLOWS_TOP: usize = 50;
const MAX_FLOWS_TOP: usize = 200;
const DEFAULT_PACKETS_LIMIT: usize = 2_000;

/// Shared lock-free server state pointing at the latest writer snapshot.
#[derive(Clone)]
pub struct AppState {
    pub snapshot: Arc<ArcSwap<StoreSnapshot>>,
    pub bound_port: u16,
    pub disk_sem: Arc<Semaphore>,
}

impl AppState {
    pub fn new(snapshot: Arc<ArcSwap<StoreSnapshot>>, bound_port: u16) -> Self {
        Self {
            snapshot,
            bound_port,
            disk_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DISK_QUERIES)),
        }
    }
}

struct CancelOnDrop {
    token: CancellationToken,
    armed: bool,
}

impl CancelOnDrop {
    fn new(token: CancellationToken) -> Self {
        Self { token, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.token.cancel();
        }
    }
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: String,
    retryable: bool,
}

fn api_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    api_error_retryable(status, code, message, false)
}

fn api_error_retryable(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    retryable: bool,
) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        Json(ErrorEnvelope {
            error: ErrorBody {
                code,
                message: message.into(),
                retryable,
            },
        }),
    )
        .into_response()
}

/// Builds the Axum router with Host/Origin security guards, `/api/v1` endpoints, and UI assets.
#[cfg(test)]
pub fn build_router(state: AppState, ui_dir: Option<PathBuf>) -> Router {
    let source = match ui_dir {
        Some(dir) if dir.exists() => UiSource::Dir(dir),
        _ => UiSource::Embedded,
    };
    build_router_with_ui(state, source)
}

/// Builds the Axum router with an explicit [`UiSource`] (`Embedded`, `Dir`, or `ApiOnly`).
pub fn build_router_with_ui(state: AppState, ui_source: UiSource) -> Router {
    let mut app = Router::new()
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/range", get(get_range))
        .route("/api/v1/buckets", get(get_buckets))
        .route("/api/v1/flows", get(get_flows))
        .route("/api/v1/flows/{flow_id}", get(get_flow_detail))
        .route("/api/v1/flows/{flow_id}/packets", get(get_flow_packets))
        .route("/api/v1/packets", get(get_packets))
        .route("/api/v1/incidents", get(get_incidents))
        .route("/api/v1/export.pcap", get(get_export_pcap))
        .route("/api/{*rest}", get(api_not_found))
        .with_state(state.clone());

    match ui_source {
        UiSource::Dir(dir) => {
            let index = dir.join("index.html");
            let service = ServeDir::new(dir).not_found_service(ServeFile::new(index));
            app = app.fallback_service(service);
        }
        UiSource::Embedded => {
            app = app
                .route("/", get(serve_embedded_index))
                .route("/index.html", get(serve_embedded_index))
                .route("/app.js", get(serve_embedded_js))
                .route("/app.js.map", get(serve_embedded_map))
                .fallback(get(serve_embedded_index));
        }
        UiSource::ApiOnly => {}
    }

    app.layer(middleware::from_fn_with_state(state, security_middleware))
}

async fn serve_embedded_index() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
        ],
        embedded::INDEX_HTML,
    )
        .into_response()
}

async fn serve_embedded_js() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/javascript; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
        ],
        embedded::APP_JS,
    )
        .into_response()
}

async fn serve_embedded_map() -> Response {
    match embedded::APP_JS_MAP {
        Some(bytes) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            )],
            bytes,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn security_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let port = state.bound_port;
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|host| is_allowed_host(host, port));

    if !host_ok {
        return api_error(
            StatusCode::MISDIRECTED_REQUEST,
            "INVALID_HOST",
            format!("Host header must be 127.0.0.1:{port}, localhost:{port}, or [::1]:{port}"),
        );
    }

    if let Some(origin) = req.headers().get(header::ORIGIN) {
        let origin_ok = origin
            .to_str()
            .ok()
            .is_some_and(|orig| is_allowed_origin(orig, port));
        if !origin_ok {
            return api_error(
                StatusCode::FORBIDDEN,
                "FORBIDDEN_ORIGIN",
                format!(
                    "Origin must match http://127.0.0.1:{port}, http://localhost:{port}, or http://[::1]:{port}"
                ),
            );
        }
    }

    let mut resp = next.run(req).await;
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn is_allowed_host(host: &str, port: u16) -> bool {
    host == format!("127.0.0.1:{port}")
        || host.eq_ignore_ascii_case(&format!("localhost:{port}"))
        || host == format!("[::1]:{port}")
}

fn is_allowed_origin(origin: &str, port: u16) -> bool {
    origin == format!("http://127.0.0.1:{port}")
        || origin.eq_ignore_ascii_case(&format!("http://localhost:{port}"))
        || origin == format!("http://[::1]:{port}")
}

async fn api_not_found() -> Response {
    api_error(StatusCode::NOT_FOUND, "NOT_FOUND", "unknown API endpoint")
}

#[derive(Serialize)]
struct ReasonCounts {
    total: u64,
    by_reason: BTreeMap<&'static str, u64>,
}

#[derive(Serialize)]
struct DetectorStatusJson {
    warmup_done: bool,
    capture_mode: &'static str,
    incident_count: usize,
}

#[derive(Serialize)]
struct StatusResponse {
    mode: &'static str,
    done: bool,
    anonymized: bool,
    anonymize_mode: &'static str,
    packets_read: u64,
    parsed: u64,
    ignored: ReasonCounts,
    truncated: ReasonCounts,
    malformed: ReasonCounts,
    clock_clamped: u64,
    ring_full_retries: u64,
    ring_drops: u64,
    kernel_drops: u64,
    blocks: usize,
    bytes_on_disk: u64,
    min_ts_us: Option<u64>,
    max_ts_us: Option<u64>,
    active_flows: usize,
    flow_evictions: u64,
    late_packets: u64,
    detector: DetectorStatusJson,
}

fn build_reason_map(total: u64, names: &[&'static str], counts: &[u64]) -> ReasonCounts {
    let mut by_reason = BTreeMap::new();
    for (&name, &count) in names.iter().zip(counts.iter()) {
        if count > 0 {
            by_reason.insert(name, count);
        }
    }
    ReasonCounts { total, by_reason }
}

async fn get_status(State(state): State<AppState>) -> Response {
    let snap = state.snapshot.load();
    let c = &snap.counters;
    let body = StatusResponse {
        mode: snap.mode,
        done: snap.done,
        anonymized: snap.anonymized,
        anonymize_mode: snap.anonymize_mode,
        packets_read: c.total_read,
        parsed: c.parsed_ok,
        ignored: build_reason_map(c.ignored_total(), &IgnoredProto::NAMES, &c.ignored),
        truncated: build_reason_map(c.truncated_total(), &TruncatedAt::NAMES, &c.truncated),
        malformed: build_reason_map(c.malformed_total(), &ParseError::NAMES, &c.malformed),
        clock_clamped: snap.clock_clamped,
        ring_full_retries: snap.ring_full_retries,
        ring_drops: snap.ring_drops,
        kernel_drops: snap.kernel_drops,
        blocks: snap.blocks.len(),
        bytes_on_disk: snap.bytes_on_disk,
        min_ts_us: snap.min_ts_us,
        max_ts_us: snap.max_ts_us,
        active_flows: snap.active_flows,
        flow_evictions: snap.flow_evictions,
        late_packets: snap.pyramid.late_packets,
        detector: DetectorStatusJson {
            warmup_done: snap.detector_warmed_up,
            capture_mode: snap.detector_mode.as_str(),
            incident_count: snap.incidents.len(),
        },
    };
    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(body),
    )
        .into_response()
}

#[derive(Serialize)]
struct RangeResponse {
    min_ts_us: Option<u64>,
    max_ts_us: Option<u64>,
    sealed_before_ts_us: u64,
    resolutions_us: [u64; 5],
    late_packets: u64,
}

async fn get_range(State(state): State<AppState>) -> Response {
    let snap = state.snapshot.load();
    let body = RangeResponse {
        min_ts_us: snap.min_ts_us,
        max_ts_us: snap.max_ts_us,
        sealed_before_ts_us: snap.sealed_before_ts_us,
        resolutions_us: RESOLUTIONS_US,
        late_packets: snap.pyramid.late_packets,
    };
    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(body),
    )
        .into_response()
}

fn percent_decode(raw: &str) -> Result<String, &'static str> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let h1 = *bytes.get(i + 1).ok_or("incomplete percent escape")?;
                let h2 = *bytes.get(i + 2).ok_or("incomplete percent escape")?;
                let hex = |c: u8| -> Result<u8, &'static str> {
                    match c {
                        b'0'..=b'9' => Ok(c - b'0'),
                        b'a'..=b'f' => Ok(c - b'a' + 10),
                        b'A'..=b'F' => Ok(c - b'A' + 10),
                        _ => Err("invalid hex in percent escape"),
                    }
                };
                out.push((hex(h1)? << 4) | hex(h2)?);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "query parameter is not valid UTF-8")
}

fn parse_query_pairs(raw: Option<&str>) -> Result<Vec<(String, String)>, &'static str> {
    let Some(qs) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for pair in qs.split('&').filter(|s| !s.is_empty()) {
        let Some((k, v)) = pair.split_once('=') else {
            return Err("malformed query parameter");
        };
        out.push((percent_decode(k)?, percent_decode(v)?));
    }
    Ok(out)
}

fn parse_buckets_query(raw: Option<&str>) -> Result<(u64, u64, Option<u64>, u32), &'static str> {
    if raw.is_none() {
        return Err("missing query string; expected ?from=<u64>&to=<u64>");
    }
    let pairs = parse_query_pairs(raw)?;
    let mut from: Option<u64> = None;
    let mut to: Option<u64> = None;
    let mut res_us: Option<u64> = None;
    let mut px: u32 = DEFAULT_PX;

    for (k, v) in pairs {
        match k.as_str() {
            "from" => {
                from = Some(v.parse::<u64>().map_err(|_| "invalid u64 for 'from'")?);
            }
            "to" => {
                to = Some(v.parse::<u64>().map_err(|_| "invalid u64 for 'to'")?);
            }
            "res" => {
                let parsed = v.parse::<u64>().map_err(|_| "invalid u64 for 'res'")?;
                if !RESOLUTIONS_US.contains(&parsed) {
                    return Err("unsupported 'res'; expected 1000|10000|100000|1000000|10000000");
                }
                res_us = Some(parsed);
            }
            "px" => {
                let parsed = v.parse::<u32>().map_err(|_| "invalid u32 for 'px'")?;
                if parsed == 0 {
                    return Err("'px' must be >= 1");
                }
                px = parsed;
            }
            _ => {}
        }
    }

    let from = from.ok_or("missing required 'from' parameter")?;
    let to = to.ok_or("missing required 'to' parameter")?;
    if from > to {
        return Err("'from' must be <= 'to'");
    }
    Ok((from, to, res_us, px))
}

/// M4 / max-preserving reduction across `px` pixel columns (never smooths away spikes like LTTB).
fn m4_reduce_buckets(slice: &[AggBucket], px: usize) -> Vec<AggBucket> {
    let cols = px.max(1);
    if slice.len() <= cols * 2 {
        return slice.to_vec();
    }
    let mut keep_indices = Vec::with_capacity(cols * 4);
    let n = slice.len();
    for c in 0..cols {
        let start = (c * n) / cols;
        let end = (((c + 1) * n) / cols).max(start + 1).min(n);
        if start >= end {
            continue;
        }
        let mut argmax_pkts = start;
        let mut argmin_pkts = start;
        let mut argmax_peak = start;
        for (offset, b) in slice[start..end].iter().enumerate() {
            let idx = start + offset;
            if b.packets > slice[argmax_pkts].packets {
                argmax_pkts = idx;
            }
            if b.packets < slice[argmin_pkts].packets {
                argmin_pkts = idx;
            }
            if b.peak_1ms_pps > slice[argmax_peak].peak_1ms_pps {
                argmax_peak = idx;
            }
        }
        let mut col_picks = [start, argmin_pkts, argmax_pkts, argmax_peak, end - 1];
        col_picks.sort_unstable();
        for &idx in &col_picks {
            if keep_indices.last().copied() != Some(idx) {
                keep_indices.push(idx);
            }
        }
    }
    keep_indices.into_iter().map(|i| slice[i]).collect()
}

fn select_bucket_slice<'a>(
    snap: &'a StoreSnapshot,
    from: u64,
    to: u64,
    explicit_res: Option<u64>,
    px: u32,
) -> (u64, &'a [AggBucket]) {
    let slice_at = |res_us: u64| -> &'a [AggBucket] {
        let src =
            if res_us == RES_1S_US && snap.pyramid.res_1s.is_empty() && !snap.buckets.is_empty() {
                snap.buckets.as_slice()
            } else {
                snap.pyramid.buckets_for_res(res_us).unwrap_or(&[])
            };
        let bucket_from = (from / res_us) * res_us;
        let start = src.partition_point(|b| b.ts_us < bucket_from);
        let end = src.partition_point(|b| b.ts_us <= to);
        &src[start..end]
    };

    if let Some(r) = explicit_res {
        return (r, slice_at(r));
    }

    // Auto-select finest populated resolution where both grid span and sparse slice fit <= 4 * px.
    let target_max = (px as usize).saturating_mul(4);
    let span = to.saturating_sub(from);
    for &r in &RESOLUTIONS_US {
        let level_has_data = if r == RES_1S_US {
            !snap.pyramid.res_1s.is_empty() || !snap.buckets.is_empty()
        } else {
            snap.pyramid
                .buckets_for_res(r)
                .is_some_and(|v| !v.is_empty())
        };
        if !level_has_data {
            continue;
        }
        let ticks = (span / r).saturating_add(1);
        let s = slice_at(r);
        if ticks <= target_max as u64 && s.len() <= target_max {
            return (r, s);
        }
    }
    (RES_1S_US, slice_at(RES_1S_US))
}

async fn get_buckets(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let (from, to, explicit_res, px) = match parse_buckets_query(raw_query.as_deref()) {
        Ok(q) => q,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, "INVALID_QUERY", msg),
    };

    let snap = state.snapshot.load();
    let (res_us, slice) = select_bucket_slice(&snap, from, to, explicit_res, px);

    if slice.len() > MAX_BUCKETS_PER_FRAME {
        return api_error(
            StatusCode::BAD_REQUEST,
            "RANGE_TOO_LARGE",
            format!(
                "bucket count {} exceeds cap {MAX_BUCKETS_PER_FRAME}",
                slice.len()
            ),
        );
    }

    let reduced;
    let out_slice = if slice.len() > (px as usize).saturating_mul(2) {
        reduced = m4_reduce_buckets(slice, px as usize);
        reduced.as_slice()
    } else {
        slice
    };

    let is_sealed = snap.sealed_before_ts_us > 0 && to <= snap.sealed_before_ts_us;
    let flags = if is_sealed { 0 } else { NCB1_FLAG_LIVE_EDGE };
    let payload = match encode_ncb1(out_slice, from, res_us, flags, snap.sealed_before_ts_us) {
        Ok(bytes) => bytes,
        Err(e) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "ENCODE_FAILED",
                format!("failed encoding NCB1 frame: {e:?}"),
            );
        }
    };

    if is_sealed {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in payload.as_ref() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let etag = format!("\"ncb1-{res_us}-{from}-{to}-{}-{h:016x}\"", out_slice.len());
        if let Some(inm) = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            && etag_matches(inm, &etag)
        {
            return (
                StatusCode::NOT_MODIFIED,
                [
                    (
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("private, max-age=31536000, immutable"),
                    ),
                    (
                        header::ETAG,
                        HeaderValue::from_str(&etag)
                            .unwrap_or_else(|_| HeaderValue::from_static("\"ncb1\"")),
                    ),
                ],
                Body::empty(),
            )
                .into_response();
        }
        return (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/vnd.netchronos.buckets+bin"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, max-age=31536000, immutable"),
                ),
                (
                    header::ETAG,
                    HeaderValue::from_str(&etag)
                        .unwrap_or_else(|_| HeaderValue::from_static("\"ncb1\"")),
                ),
            ],
            Body::from(payload),
        )
            .into_response();
    }

    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/vnd.netchronos.buckets+bin"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Body::from(payload),
    )
        .into_response()
}

#[derive(Serialize)]
struct FlowJson {
    flow_id: u32,
    src_ip: String,
    dst_ip: String,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    proto_name: &'static str,
    first_ts_us: u64,
    last_ts_us: u64,
    packets: u64,
    bytes: u64,
    packets_dir0: u32,
    packets_dir1: u32,
    bytes_dir0: u64,
    bytes_dir1: u64,
    retx: u64,
    ooo: u64,
    dup_acks: u64,
    rsts: u16,
    irtt_us: Option<u32>,
    srtt_us: Option<f32>,
    rtt_p99_us: u32,
    flags: u8,
}

impl From<&FlowSummary> for FlowJson {
    fn from(f: &FlowSummary) -> Self {
        let proto_name = match f.key.proto {
            6 => "TCP",
            17 => "UDP",
            1 => "ICMP",
            _ => "OTHER",
        };
        Self {
            flow_id: f.flow_id,
            src_ip: Ipv4Addr::from(f.key.addr_lo).to_string(),
            dst_ip: Ipv4Addr::from(f.key.addr_hi).to_string(),
            src_port: f.key.port_lo,
            dst_port: f.key.port_hi,
            proto: f.key.proto,
            proto_name,
            first_ts_us: f.first_ts_us,
            last_ts_us: f.last_ts_us,
            packets: f.total_packets(),
            bytes: f.total_bytes(),
            packets_dir0: f.packets[0],
            packets_dir1: f.packets[1],
            bytes_dir0: f.bytes[0],
            bytes_dir1: f.bytes[1],
            retx: f.total_retx(),
            ooo: f.total_ooo(),
            dup_acks: f.total_dupacks(),
            rsts: f.rsts,
            irtt_us: f.irtt_us,
            srtt_us: f.srtt_us,
            rtt_p99_us: f.rtt_p99_est_us(),
            flags: f.summary_flags(),
        }
    }
}

#[derive(Serialize)]
struct FlowsResponse {
    flows: Vec<FlowJson>,
    total_flows: usize,
}

async fn get_flows(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let pairs = match parse_query_pairs(raw_query.as_deref()) {
        Ok(p) => p,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, "INVALID_QUERY", msg),
    };

    let mut from: Option<u64> = None;
    let mut to: Option<u64> = None;
    let mut sort_raw: Option<String> = None;
    let mut top: usize = DEFAULT_FLOWS_TOP;
    let mut filter_raw: Option<String> = None;

    for (k, v) in pairs {
        match k.as_str() {
            "from" => match v.parse::<u64>() {
                Ok(n) => from = Some(n),
                Err(_) => {
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "INVALID_QUERY",
                        "invalid u64 for 'from'",
                    );
                }
            },
            "to" => match v.parse::<u64>() {
                Ok(n) => to = Some(n),
                Err(_) => {
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "INVALID_QUERY",
                        "invalid u64 for 'to'",
                    );
                }
            },
            "sort" => sort_raw = Some(v),
            "top" => match v.parse::<usize>() {
                Ok(n) if (1..=MAX_FLOWS_TOP).contains(&n) => top = n,
                _ => {
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "INVALID_QUERY",
                        format!("'top' must be 1..={MAX_FLOWS_TOP}"),
                    );
                }
            },
            "filter" => filter_raw = Some(v),
            _ => {}
        }
    }

    let sort = match FlowSort::parse(sort_raw.as_deref()) {
        Ok(s) => s,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, "INVALID_QUERY", msg),
    };

    let filter = match filter_raw.as_deref() {
        Some(raw) => match FilterAst::parse(raw) {
            Ok(ast) => ast,
            Err(e) => {
                return api_error(StatusCode::BAD_REQUEST, "INVALID_FILTER", e.to_string());
            }
        },
        None => FilterAst::empty(),
    };

    let snap = state.snapshot.load();
    let from = from.or(snap.min_ts_us).unwrap_or(0);
    let to = to.or(snap.max_ts_us).unwrap_or(u64::MAX);
    if from > to {
        return api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_QUERY",
            "'from' must be <= 'to'",
        );
    }

    let is_sealed = snap.sealed_before_ts_us > 0 && to <= snap.sealed_before_ts_us;
    let fi = snap.flow_index();
    let total_flows = fi.len();
    let top_flows = fi.query_top(from, to, &filter, sort, top);
    let resp = FlowsResponse {
        flows: top_flows.iter().map(FlowJson::from).collect(),
        total_flows,
    };

    if is_sealed {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for f in &top_flows {
            h ^= u64::from(f.flow_id).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            h = h.rotate_left(13) ^ f.total_bytes();
        }
        let etag = format!("\"flows-{from}-{to}-{top}-{h:016x}\"");
        if let Some(inm) = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            && etag_matches(inm, &etag)
        {
            return (
                StatusCode::NOT_MODIFIED,
                [
                    (
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("private, max-age=31536000, immutable"),
                    ),
                    (
                        header::ETAG,
                        HeaderValue::from_str(&etag)
                            .unwrap_or_else(|_| HeaderValue::from_static("\"flows\"")),
                    ),
                ],
                Body::empty(),
            )
                .into_response();
        }
        return (
            StatusCode::OK,
            [
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, max-age=31536000, immutable"),
                ),
                (
                    header::ETAG,
                    HeaderValue::from_str(&etag)
                        .unwrap_or_else(|_| HeaderValue::from_static("\"flows\"")),
                ),
            ],
            Json(resp),
        )
            .into_response();
    }

    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(resp),
    )
        .into_response()
}

async fn get_flow_detail(
    State(state): State<AppState>,
    AxumPath(flow_id): AxumPath<u32>,
) -> Response {
    let snap = state.snapshot.load();
    let Some(flow) = snap.flow_index().get_by_id(flow_id) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "FLOW_NOT_FOUND",
            format!("flow_id {flow_id} not found"),
        );
    };
    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(FlowJson::from(flow)),
    )
        .into_response()
}

const DEFAULT_INCIDENTS_LIMIT: usize = 200;
const MAX_INCIDENTS_LIMIT: usize = 2_000;

#[derive(Serialize)]
struct IncidentOffenderJson {
    kind: &'static str,
    label: String,
    ip: String,
    flow_id: Option<u32>,
    count: u64,
}

#[derive(Serialize)]
struct IncidentJson {
    id: u64,
    kind: &'static str,
    severity: &'static str,
    start_ts_us: u64,
    end_ts_us: u64,
    peak_ts_us: u64,
    peak_value: f64,
    threshold_value: f64,
    baseline_median: f64,
    capture_mode: &'static str,
    offenders: Vec<IncidentOffenderJson>,
    summary: String,
}

impl From<&IncidentRecord> for IncidentJson {
    fn from(inc: &IncidentRecord) -> Self {
        let offenders = inc
            .offenders
            .iter()
            .map(|o| {
                let ip = Ipv4Addr::from(o.ip_u32).to_string();
                let (kind, label, flow_id) = if o.is_flow_id {
                    ("flow", format!("flow #{} ({ip})", o.key), Some(o.key))
                } else {
                    ("ip", ip.clone(), None)
                };
                IncidentOffenderJson {
                    kind,
                    label,
                    ip,
                    flow_id,
                    count: o.count,
                }
            })
            .collect();
        Self {
            id: inc.id,
            kind: inc.kind.as_str(),
            severity: inc.severity.as_str(),
            start_ts_us: inc.start_ts_us,
            end_ts_us: inc.end_ts_us,
            peak_ts_us: inc.peak_ts_us,
            peak_value: inc.peak_value,
            threshold_value: inc.threshold_value,
            baseline_median: inc.baseline_median,
            capture_mode: inc.capture_mode.as_str(),
            offenders,
            summary: inc.summary.clone(),
        }
    }
}

#[derive(Serialize)]
struct IncidentsResponse {
    incidents: Vec<IncidentJson>,
    total_incidents: usize,
    detector_mode: &'static str,
    warmup_done: bool,
    caveat: &'static str,
}

async fn get_incidents(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let pairs = match parse_query_pairs(raw_query.as_deref()) {
        Ok(p) => p,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, "INVALID_QUERY", msg),
    };

    let mut from: Option<u64> = None;
    let mut to: Option<u64> = None;
    let mut kinds_filter: Option<Vec<IncidentKind>> = None;
    let mut limit: usize = DEFAULT_INCIDENTS_LIMIT;

    for (k, v) in pairs {
        match k.as_str() {
            "from" => match v.parse::<u64>() {
                Ok(n) => from = Some(n),
                Err(_) => {
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "INVALID_QUERY",
                        "invalid u64 for 'from'",
                    );
                }
            },
            "to" => match v.parse::<u64>() {
                Ok(n) => to = Some(n),
                Err(_) => {
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "INVALID_QUERY",
                        "invalid u64 for 'to'",
                    );
                }
            },
            "kind" if !v.trim().is_empty() => {
                let mut parsed = Vec::new();
                for part in v.split(',') {
                    let trimmed = part.trim();
                    if let Some(kind) = IncidentKind::parse(trimmed) {
                        parsed.push(kind);
                    } else {
                        return api_error(
                            StatusCode::BAD_REQUEST,
                            "INVALID_QUERY",
                            format!("unsupported incident kind '{trimmed}'"),
                        );
                    }
                }
                kinds_filter = Some(parsed);
            }
            "limit" => match v.parse::<usize>() {
                Ok(n) if (1..=MAX_INCIDENTS_LIMIT).contains(&n) => limit = n,
                _ => {
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "INVALID_QUERY",
                        format!("'limit' must be 1..={MAX_INCIDENTS_LIMIT}"),
                    );
                }
            },
            _ => {}
        }
    }

    let snap = state.snapshot.load();
    let from = from.or(snap.min_ts_us).unwrap_or(0);
    let to = to.or(snap.max_ts_us).unwrap_or(u64::MAX);
    if from > to {
        return api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_QUERY",
            "'from' must be <= 'to'",
        );
    }

    let mut matched = Vec::new();
    for inc in &snap.incidents {
        if inc.end_ts_us < from || inc.start_ts_us > to {
            continue;
        }
        if let Some(ref allow) = kinds_filter
            && !allow.contains(&inc.kind)
        {
            continue;
        }
        matched.push(inc);
        if matched.len() >= limit {
            break;
        }
    }

    let resp = IncidentsResponse {
        incidents: matched.iter().copied().map(IncidentJson::from).collect(),
        total_incidents: snap.incidents.len(),
        detector_mode: snap.detector_mode.as_str(),
        warmup_done: snap.detector_warmed_up,
        caveat: "heuristic marker, not attack attribution",
    };

    let is_sealed = snap.sealed_before_ts_us > 0 && to <= snap.sealed_before_ts_us;
    if is_sealed {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for inc in &matched {
            h ^= inc.id.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            h = h.rotate_left(13) ^ inc.end_ts_us;
        }
        let etag = format!("\"incidents-{from}-{to}-{limit}-{h:016x}\"");
        if let Some(inm) = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            && etag_matches(inm, &etag)
        {
            return (
                StatusCode::NOT_MODIFIED,
                [
                    (
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("private, max-age=31536000, immutable"),
                    ),
                    (
                        header::ETAG,
                        HeaderValue::from_str(&etag)
                            .unwrap_or_else(|_| HeaderValue::from_static("\"incidents\"")),
                    ),
                ],
                Body::empty(),
            )
                .into_response();
        }
        return (
            StatusCode::OK,
            [
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, max-age=31536000, immutable"),
                ),
                (
                    header::ETAG,
                    HeaderValue::from_str(&etag)
                        .unwrap_or_else(|_| HeaderValue::from_static("\"incidents\"")),
                ),
            ],
            Json(resp),
        )
            .into_response();
    }

    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(resp),
    )
        .into_response()
}

struct ParsedPacketsParams {
    from: u64,
    to: u64,
    filter: FilterAst,
    limit: usize,
    cursor: Option<(u64, u32)>,
}

fn parse_packets_query(
    raw: Option<&str>,
    default_from: Option<u64>,
    default_to: Option<u64>,
    require_range: bool,
    forced_flow_id: Option<u32>,
) -> Result<ParsedPacketsParams, (&'static str, String)> {
    let pairs = parse_query_pairs(raw).map_err(|m| ("INVALID_QUERY", m.to_string()))?;
    let mut from: Option<u64> = None;
    let mut to: Option<u64> = None;
    let mut filter_raw: Option<String> = None;
    let mut limit: usize = DEFAULT_PACKETS_LIMIT;
    let mut cursor_ts: Option<u64> = None;
    let mut cursor_seq: Option<u32> = None;

    for (k, v) in pairs {
        match k.as_str() {
            "from" => {
                from = Some(
                    v.parse::<u64>()
                        .map_err(|_| ("INVALID_QUERY", "invalid u64 for 'from'".to_string()))?,
                );
            }
            "to" => {
                to = Some(
                    v.parse::<u64>()
                        .map_err(|_| ("INVALID_QUERY", "invalid u64 for 'to'".to_string()))?,
                );
            }
            "filter" => filter_raw = Some(v),
            "limit" => {
                let parsed = v
                    .parse::<usize>()
                    .map_err(|_| ("INVALID_QUERY", "invalid usize for 'limit'".to_string()))?;
                if parsed == 0 || parsed > MAX_PACKETS_PER_FRAME {
                    return Err((
                        "INVALID_QUERY",
                        format!("'limit' must be 1..={MAX_PACKETS_PER_FRAME}"),
                    ));
                }
                limit = parsed;
            }
            "cursor_ts" => {
                cursor_ts =
                    Some(v.parse::<u64>().map_err(|_| {
                        ("INVALID_QUERY", "invalid u64 for 'cursor_ts'".to_string())
                    })?);
            }
            "cursor_seq" => {
                cursor_seq =
                    Some(v.parse::<u32>().map_err(|_| {
                        ("INVALID_QUERY", "invalid u32 for 'cursor_seq'".to_string())
                    })?);
            }
            _ => {}
        }
    }

    let from = if require_range {
        from.ok_or((
            "INVALID_QUERY",
            "missing required 'from' parameter".to_string(),
        ))?
    } else {
        from.or(default_from).unwrap_or(0)
    };
    let to = if require_range {
        to.ok_or((
            "INVALID_QUERY",
            "missing required 'to' parameter".to_string(),
        ))?
    } else {
        to.or(default_to).unwrap_or(u64::MAX)
    };
    if from > to {
        return Err(("INVALID_QUERY", "'from' must be <= 'to'".to_string()));
    }

    let mut filter = match filter_raw.as_deref() {
        Some(raw) => FilterAst::parse(raw).map_err(|e| ("INVALID_FILTER", e.to_string()))?,
        None => FilterAst::empty(),
    };
    if let Some(fid) = forced_flow_id {
        if filter.clauses.len() >= nc_engine::filter::MAX_FILTER_CLAUSES {
            return Err((
                "INVALID_FILTER",
                "filter has max clauses; cannot append flow scope".to_string(),
            ));
        }
        filter.clauses.push(FilterClause::FlowId(fid));
    }

    let cursor = match (cursor_ts, cursor_seq) {
        (Some(ts), Some(seq)) => Some((ts, seq)),
        (Some(ts), None) => Some((ts, 0)),
        (None, Some(_)) => {
            return Err((
                "INVALID_QUERY",
                "'cursor_seq' requires 'cursor_ts'".to_string(),
            ));
        }
        (None, None) => None,
    };

    Ok(ParsedPacketsParams {
        from,
        to,
        filter,
        limit,
        cursor,
    })
}

async fn get_packets(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    serve_packets_common(state, headers, raw_query, true, None).await
}

async fn get_flow_packets(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(flow_id): AxumPath<u32>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    serve_packets_common(state, headers, raw_query, false, Some(flow_id)).await
}

async fn serve_packets_common(
    state: AppState,
    headers: HeaderMap,
    raw_query: Option<String>,
    require_range: bool,
    forced_flow_id: Option<u32>,
) -> Response {
    let snap = state.snapshot.load();
    let params = match parse_packets_query(
        raw_query.as_deref(),
        snap.min_ts_us,
        snap.max_ts_us,
        require_range,
        forced_flow_id,
    ) {
        Ok(p) => p,
        Err((code, msg)) => return api_error(StatusCode::BAD_REQUEST, code, msg),
    };

    let is_sealed = snap.sealed_before_ts_us > 0 && params.to <= snap.sealed_before_ts_us;
    let etag = if is_sealed {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in raw_query.as_deref().unwrap_or("").as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let flow_tag = forced_flow_id.unwrap_or(0);
        let tag = format!(
            "\"ncp1-{flow_tag}-{}-{}-{}-{h:016x}\"",
            params.from, params.to, params.limit
        );
        if let Some(inm) = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            && etag_matches(inm, &tag)
        {
            return (
                StatusCode::NOT_MODIFIED,
                [
                    (
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("private, max-age=31536000, immutable"),
                    ),
                    (
                        header::ETAG,
                        HeaderValue::from_str(&tag)
                            .unwrap_or_else(|_| HeaderValue::from_static("\"ncp1\"")),
                    ),
                ],
                Body::empty(),
            )
                .into_response();
        }
        Some(tag)
    } else {
        None
    };

    let Some(reader) = snap.reader.clone() else {
        let empty = match encode_ncp1(&[], params.from, false, 0, 0, 0) {
            Ok(b) => b,
            Err(e) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "ENCODE_FAILED",
                    e.to_string(),
                );
            }
        };
        return (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/vnd.netchronos.packets+bin"),
                ),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            ],
            Body::from(empty),
        )
            .into_response();
    };

    let _permit = match tokio::time::timeout(
        Duration::from_millis(DISK_SEM_TIMEOUT_MS),
        state.disk_sem.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, HeaderValue::from_static("1"))],
                api_error_retryable(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "BUSY",
                    "concurrent disk query limit reached",
                    true,
                ),
            )
                .into_response();
        }
    };

    let token = CancellationToken::new();
    let mut guard = CancelOnDrop::new(token.clone());
    let scan_token = token.clone();
    let filter = params.filter;
    let from = params.from;
    let to = params.to;
    let cursor = params.cursor;
    let limit = params.limit;

    let scan_res = tokio::task::spawn_blocking(move || {
        reader.scan_ast_cursor_with_cancel(from, to, &filter, cursor, limit, || {
            scan_token.is_cancelled()
        })
    })
    .await;

    guard.disarm();

    let scan = match scan_res {
        Ok(Ok(r)) => r,
        Ok(Err(StoreError::Cancelled)) => {
            return api_error(StatusCode::REQUEST_TIMEOUT, "CANCELLED", "query cancelled");
        }
        Ok(Err(e)) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "STORE_ERROR",
                e.to_string(),
            );
        }
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "JOIN_ERROR",
                format!("blocking worker panicked: {e}"),
            );
        }
    };

    let payload = match encode_ncp1(
        &scan.rows,
        from,
        scan.has_more,
        scan.next_cursor_ts_us,
        scan.next_cursor_seq,
        scan.scanned_blocks,
    ) {
        Ok(b) => b,
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ENCODE_FAILED",
                e.to_string(),
            );
        }
    };

    if let Some(tag) = etag {
        return (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/vnd.netchronos.packets+bin"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, max-age=31536000, immutable"),
                ),
                (
                    header::ETAG,
                    HeaderValue::from_str(&tag)
                        .unwrap_or_else(|_| HeaderValue::from_static("\"ncp1\"")),
                ),
            ],
            Body::from(payload),
        )
            .into_response();
    }

    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/vnd.netchronos.packets+bin"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Body::from(payload),
    )
        .into_response()
}

async fn get_export_pcap(State(state): State<AppState>, RawQuery(raw_query): RawQuery) -> Response {
    let pairs = match parse_query_pairs(raw_query.as_deref()) {
        Ok(p) => p,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, "INVALID_QUERY", msg),
    };

    let mut from: Option<u64> = None;
    let mut to: Option<u64> = None;
    let mut filter_raw: Option<String> = None;
    let mut req_limit: usize = MAX_EXPORT_PACKETS;

    for (k, v) in pairs {
        match k.as_str() {
            "from" => match v.parse::<u64>() {
                Ok(n) => from = Some(n),
                Err(_) => {
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "INVALID_QUERY",
                        "invalid u64 for 'from'",
                    );
                }
            },
            "to" => match v.parse::<u64>() {
                Ok(n) => to = Some(n),
                Err(_) => {
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "INVALID_QUERY",
                        "invalid u64 for 'to'",
                    );
                }
            },
            "filter" => filter_raw = Some(v),
            "limit" => match v.parse::<usize>() {
                Ok(n) if n >= 1 => req_limit = n,
                _ => {
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "INVALID_QUERY",
                        "'limit' must be >= 1",
                    );
                }
            },
            _ => {}
        }
    }

    let snap = state.snapshot.load();
    let from = from.or(snap.min_ts_us).unwrap_or(0);
    let to = to.or(snap.max_ts_us).unwrap_or(u64::MAX);
    if from > to {
        return api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_QUERY",
            "'from' must be <= 'to'",
        );
    }

    let filter = match filter_raw.as_deref() {
        Some(raw) => match FilterAst::parse(raw) {
            Ok(ast) => ast,
            Err(e) => return api_error(StatusCode::BAD_REQUEST, "INVALID_FILTER", e.to_string()),
        },
        None => FilterAst::empty(),
    };

    let eff_limit = req_limit.min(MAX_EXPORT_PACKETS);

    let Some(reader) = snap.reader.clone() else {
        let mut resp = Response::new(Body::from(encode_pcap_global_header().to_vec()));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.tcpdump.pcap"),
        );
        resp.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"netchronos-export.pcap\""),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return resp;
    };

    let permit = match tokio::time::timeout(
        Duration::from_millis(DISK_SEM_TIMEOUT_MS),
        state.disk_sem.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, HeaderValue::from_static("1"))],
                api_error_retryable(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "BUSY",
                    "concurrent disk query limit reached",
                    true,
                ),
            )
                .into_response();
        }
    };

    // Probe up to eff_limit + 1 rows across cursor chunks (backed by LRU) so X-NC-Truncated
    // is exact BEFORE sending HTTP headers while streaming chunks in bounded 64 KiB memory.
    let token = CancellationToken::new();
    let mut guard = CancelOnDrop::new(token.clone());
    let probe_token = token.clone();
    let probe_reader = reader.clone();
    let probe_filter = filter.clone();

    let truncated = match tokio::task::spawn_blocking(move || -> Result<bool, StoreError> {
        let mut cursor = None;
        let mut count = 0usize;
        let mut est_bytes = PCAP_GLOBAL_HEADER_LEN;
        loop {
            let chunk = probe_reader.scan_ast_cursor_with_cancel(
                from,
                to,
                &probe_filter,
                cursor,
                16_384,
                || probe_token.is_cancelled(),
            )?;
            for item in &chunk.rows {
                let rec_len = synthetic_record_byte_len(&item.row.meta);
                if count >= eff_limit || est_bytes + rec_len > MAX_EXPORT_BYTES {
                    return Ok(true);
                }
                count += 1;
                est_bytes += rec_len;
            }
            if !chunk.has_more {
                return Ok(false);
            }
            cursor = Some((chunk.next_cursor_ts_us, chunk.next_cursor_seq));
        }
    })
    .await
    {
        Ok(Ok(t)) => t,
        Ok(Err(StoreError::Cancelled)) => {
            return api_error(StatusCode::REQUEST_TIMEOUT, "CANCELLED", "export cancelled");
        }
        Ok(Err(e)) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "STORE_ERROR",
                e.to_string(),
            );
        }
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "JOIN_ERROR",
                format!("export worker panicked: {e}"),
            );
        }
    };
    guard.disarm();

    let (mut writer, reader_half) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let _permit_guard = permit;
        let mut buf = Vec::with_capacity(64 * 1024);
        buf.extend_from_slice(&encode_pcap_global_header());
        let mut cursor = None;
        let mut written_pkts = 0usize;
        let mut total_bytes = PCAP_GLOBAL_HEADER_LEN;

        'export: loop {
            let r = reader.clone();
            let f = filter.clone();
            let chunk = match tokio::task::spawn_blocking(move || {
                r.scan_ast_cursor_with_cancel(from, to, &f, cursor, 4_096, || false)
            })
            .await
            {
                Ok(Ok(c)) => c,
                _ => break,
            };

            for item in &chunk.rows {
                let rec_len = synthetic_record_byte_len(&item.row.meta);
                if written_pkts >= eff_limit || total_bytes + rec_len > MAX_EXPORT_BYTES {
                    break 'export;
                }
                append_synthetic_pcap_record(&item.row, &mut buf);
                written_pkts += 1;
                total_bytes += rec_len;

                if buf.len() >= 60 * 1024 {
                    if writer.write_all(&buf).await.is_err() {
                        break 'export;
                    }
                    buf.clear();
                }
            }

            if !chunk.has_more {
                break;
            }
            cursor = Some((chunk.next_cursor_ts_us, chunk.next_cursor_seq));
        }

        if !buf.is_empty() {
            let _ = writer.write_all(&buf).await;
        }
        let _ = writer.shutdown().await;
    });

    let stream = ReaderStream::new(reader_half);
    let mut resp = Response::new(Body::from_stream(stream));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/vnd.tcpdump.pcap"),
    );
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"netchronos-export.pcap\""),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if truncated {
        resp.headers_mut()
            .insert("X-NC-Truncated", HeaderValue::from_static("true"));
    }
    resp
}

fn etag_matches(header_val: &str, expected: &str) -> bool {
    let trimmed = header_val.trim();
    if trimmed == "*" {
        return true;
    }
    trimmed.split(',').any(|tag| {
        let t = tag.trim().strip_prefix("W/").unwrap_or(tag.trim());
        t == expected
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::Method;
    use nc_engine::capture::PcapReader;
    use nc_engine::detect::{
        CaptureVisibility, IncidentKind, IncidentRecord, OffenderEntry, Severity,
    };
    use nc_engine::pipeline::{PipelineConfig, spawn_replay_pipeline};
    use nc_engine::rollup::Bucket1s;
    use nc_parse::{LinkType, ParseOutcome, parse_packet};
    use std::path::Path;
    use tower::ServiceExt;

    fn repo_path(rel: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel)
    }

    fn sample_state(done: bool) -> AppState {
        let buckets = vec![
            Bucket1s {
                ts_us: 1_766_534_400_000_000,
                bytes: 1_500,
                packets: 12,
                syn: 2,
                rst: 1,
                retx: 0,
                rtt_p50_us: 0,
                rtt_p99_us: 0,
                rtt_min_us: u32::MAX,
                rtt_max_us: 0,
                rtt_sum_us: 0,
                rtt_count: 0,
                drops: 0,
                peak_1ms_pps: 4_000,
            },
            Bucket1s {
                ts_us: 1_766_534_401_000_000,
                bytes: 2_600,
                packets: 20,
                syn: 5,
                rst: 0,
                retx: 0,
                rtt_p50_us: 0,
                rtt_p99_us: 0,
                rtt_min_us: u32::MAX,
                rtt_max_us: 0,
                rtt_sum_us: 0,
                rtt_count: 0,
                drops: 0,
                peak_1ms_pps: 8_000,
            },
            Bucket1s {
                ts_us: 1_766_534_402_000_000,
                bytes: 900,
                packets: 7,
                syn: 0,
                rst: 3,
                retx: 0,
                rtt_p50_us: 0,
                rtt_p99_us: 0,
                rtt_min_us: u32::MAX,
                rtt_max_us: 0,
                rtt_sum_us: 0,
                rtt_count: 0,
                drops: 0,
                peak_1ms_pps: 3_000,
            },
        ];
        let mut snap = StoreSnapshot {
            done,
            buckets,
            incidents: vec![
                IncidentRecord {
                    id: 1,
                    kind: IncidentKind::SynFlood,
                    severity: Severity::Crit,
                    start_ts_us: 1_766_534_401_000_000,
                    end_ts_us: 1_766_534_401_999_999,
                    peak_ts_us: 1_766_534_401_000_000,
                    peak_value: 800.0,
                    threshold_value: 200.0,
                    baseline_median: 4.0,
                    capture_mode: CaptureVisibility::Bidirectional,
                    offenders: vec![OffenderEntry {
                        key: 0xC633_6405,
                        ip_u32: 0xC633_6405,
                        count: 800,
                        is_flow_id: false,
                    }],
                    summary: "synthetic syn spike".to_string(),
                },
                IncidentRecord {
                    id: 2,
                    kind: IncidentKind::RstStorm,
                    severity: Severity::Warn,
                    start_ts_us: 1_766_534_402_000_000,
                    end_ts_us: 1_766_534_402_999_999,
                    peak_ts_us: 1_766_534_402_000_000,
                    peak_value: 90.0,
                    threshold_value: 50.0,
                    baseline_median: 2.0,
                    capture_mode: CaptureVisibility::WarmupFloor,
                    offenders: vec![],
                    summary: "synthetic rst storm".to_string(),
                },
            ],
            detector_mode: CaptureVisibility::Bidirectional,
            detector_warmed_up: true,
            min_ts_us: Some(1_766_534_400_000_000),
            max_ts_us: Some(1_766_534_402_000_000),
            sealed_before_ts_us: if done { 1_766_534_402_000_001 } else { 0 },
            ..StoreSnapshot::default()
        };
        snap.counters.parsed_ok = 39;
        AppState::new(Arc::new(ArcSwap::from_pointee(snap)), 7420)
    }

    #[tokio::test]
    async fn enforces_host_421_and_origin_403_and_nosniff() {
        let app = build_router(sample_state(true), None);

        let bad_host = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/status")
            .header(header::HOST, "attacker.example:7420")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(bad_host).await.unwrap();
        assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);

        let bad_origin = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/status")
            .header(header::HOST, "127.0.0.1:7420")
            .header(header::ORIGIN, "http://evil.example:3000")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(bad_origin).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let ok_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/status")
            .header(header::HOST, "localhost:7420")
            .header(header::ORIGIN, "http://localhost:7420")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(ok_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
    }

    #[tokio::test]
    async fn bad_buckets_and_filter_queries_return_400_json_envelope() {
        let app = build_router(sample_state(true), None);
        for uri in [
            "/api/v1/buckets",
            "/api/v1/buckets?from=200&to=100",
            "/api/v1/buckets?from=abc&to=100",
            "/api/v1/buckets?from=0&to=100&px=0",
            "/api/v1/buckets?from=0&to=100&res=12345",
            "/api/v1/packets?from=0&to=100&filter=badkey%3D1",
            "/api/v1/packets?from=0&to=100&filter=port%3D9000-8000",
            "/api/v1/packets?from=0&to=100&limit=50001",
            "/api/v1/flows?sort=bogus",
            "/api/v1/flows?top=201",
            "/api/v1/incidents?kind=bogus",
            "/api/v1/incidents?limit=2001",
            "/api/v1/incidents?from=200&to=100",
            "/api/v1/export.pcap?limit=0",
            "/api/v1/export.pcap?from=200&to=100",
        ] {
            let req = Request::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:7420")
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "uri={uri}");
            let body = to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
            let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert!(val["error"]["code"].is_string());
            assert!(val["error"]["message"].is_string());
            assert_eq!(val["error"]["retryable"], false);
        }
    }

    #[tokio::test]
    async fn buckets_decodes_cleanly_aligned_and_honors_etag_304() {
        let app = build_router(sample_state(true), None);
        let uri = "/api/v1/buckets?from=1766534400000000&to=1766534402000000";

        let req = Request::builder()
            .uri(uri)
            .header(header::HOST, "127.0.0.1:7420")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cc = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(cc.contains("immutable"));
        let etag = resp
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        assert_eq!(&bytes[0..4], b"NCB1");
        assert_eq!(u32::from_le_bytes(bytes[24..28].try_into().unwrap()), 3);

        let cond_req = Request::builder()
            .uri(uri)
            .header(header::HOST, "127.0.0.1:7420")
            .header(header::IF_NONE_MATCH, etag)
            .body(Body::empty())
            .unwrap();
        let cond_resp = app.oneshot(cond_req).await.unwrap();
        assert_eq!(cond_resp.status(), StatusCode::NOT_MODIFIED);
    }

    #[tokio::test]
    async fn live_unsealed_buckets_use_no_store() {
        let app = build_router(sample_state(false), None);
        let req = Request::builder()
            .uri("/api/v1/buckets?from=1766534400000000&to=1766534402000000")
            .header(header::HOST, "127.0.0.1:7420")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert!(resp.headers().get(header::ETAG).is_none());
    }

    #[tokio::test]
    async fn end_to_end_pipeline_plus_flows_packets_cursor_and_export() {
        let pcap_path = repo_path("testdata/synth_tcp_analysis.pcap");
        let store_path =
            std::env::temp_dir().join(format!("nc_srv_h_e2e_{}.nchr", std::process::id()));
        let mut handle =
            spawn_replay_pipeline(PipelineConfig::for_replay(pcap_path, store_path.clone()))
                .unwrap();
        let snap = handle.wait().unwrap();
        assert!(snap.done);
        assert!(snap.reader.is_some());

        let state = AppState::new(Arc::new(ArcSwap::from_pointee((*snap).clone())), 7420);
        let app = build_router(state, None);

        // 1. /range reports all 5 resolutions
        let range_req = Request::builder()
            .uri("/api/v1/range")
            .header(header::HOST, "127.0.0.1:7420")
            .body(Body::empty())
            .unwrap();
        let range_resp = app.clone().oneshot(range_req).await.unwrap();
        assert_eq!(range_resp.status(), StatusCode::OK);
        let range_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(range_resp.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(
            range_json["resolutions_us"],
            serde_json::json!([1000, 10000, 100000, 1000000, 10000000])
        );

        // 2. /status + /buckets (1s explicit) conservation
        let status_req = Request::builder()
            .uri("/api/v1/status")
            .header(header::HOST, "127.0.0.1:7420")
            .body(Body::empty())
            .unwrap();
        let status_resp = app.clone().oneshot(status_req).await.unwrap();
        let status_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(status_resp.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        let parsed_total = status_json["parsed"].as_u64().unwrap();
        assert!(parsed_total > 0);

        let min_ts = snap.min_ts_us.unwrap();
        let max_ts = snap.max_ts_us.unwrap();
        let buckets_req = Request::builder()
            .uri(format!(
                "/api/v1/buckets?from={min_ts}&to={max_ts}&res=1000000"
            ))
            .header(header::HOST, "127.0.0.1:7420")
            .body(Body::empty())
            .unwrap();
        let buckets_resp = app.clone().oneshot(buckets_req).await.unwrap();
        let buf = to_bytes(buckets_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let count = u32::from_le_bytes(buf[24..28].try_into().unwrap()) as usize;
        let packets_off = 40 + crate::ncb1::align8(count * 8) + crate::ncb1::align8(count * 4);
        let mut sum_pkts = 0u64;
        for i in 0..count {
            sum_pkts += u64::from(u32::from_le_bytes(
                buf[packets_off + i * 4..packets_off + (i + 1) * 4]
                    .try_into()
                    .unwrap(),
            ));
        }
        assert_eq!(sum_pkts, parsed_total);

        // 3. /flows sorted by retx + detail
        let flows_req = Request::builder()
            .uri(format!(
                "/api/v1/flows?from={min_ts}&to={max_ts}&sort=retx&top=10"
            ))
            .header(header::HOST, "127.0.0.1:7420")
            .body(Body::empty())
            .unwrap();
        let flows_resp = app.clone().oneshot(flows_req).await.unwrap();
        assert_eq!(flows_resp.status(), StatusCode::OK);
        let flows_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(flows_resp.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let first_fid = flows_json["flows"][0]["flow_id"].as_u64().unwrap();
        assert!(flows_json["flows"][0]["retx"].as_u64().unwrap() > 0);

        // 4. Keyset cursor pagination over /packets (limit=3 pages) covers all packets without skips/dups
        let mut collected_seqs = Vec::new();
        let mut cursor_ts: Option<u64> = None;
        let mut cursor_seq: Option<u32> = None;
        loop {
            let mut uri = format!("/api/v1/packets?from={min_ts}&to={max_ts}&limit=3");
            if let (Some(cts), Some(cseq)) = (cursor_ts, cursor_seq) {
                uri.push_str(&format!("&cursor_ts={cts}&cursor_seq={cseq}"));
            }
            let p_req = Request::builder()
                .uri(&uri)
                .header(header::HOST, "127.0.0.1:7420")
                .body(Body::empty())
                .unwrap();
            let p_resp = app.clone().oneshot(p_req).await.unwrap();
            assert_eq!(p_resp.status(), StatusCode::OK);
            let p_buf = to_bytes(p_resp.into_body(), 256 * 1024).await.unwrap();
            assert_eq!(&p_buf[0..4], b"NCP1");
            let flags = u16::from_le_bytes(p_buf[6..8].try_into().unwrap());
            let base_ts = u64::from_le_bytes(p_buf[8..16].try_into().unwrap());
            let next_ts = u64::from_le_bytes(p_buf[16..24].try_into().unwrap());
            let n = u32::from_le_bytes(p_buf[24..28].try_into().unwrap()) as usize;
            let next_seq = u32::from_le_bytes(p_buf[28..32].try_into().unwrap());
            let mut ts_list = Vec::with_capacity(n);
            for i in 0..n {
                if (flags & 2) != 0 {
                    ts_list.push(u64::from_le_bytes(
                        p_buf[40 + i * 8..40 + (i + 1) * 8].try_into().unwrap(),
                    ));
                } else {
                    ts_list.push(
                        base_ts
                            + u64::from(u32::from_le_bytes(
                                p_buf[40 + i * 4..40 + (i + 1) * 4].try_into().unwrap(),
                            )),
                    );
                }
            }
            collected_seqs.extend(ts_list);
            if (flags & 1) == 0 {
                break;
            }
            cursor_ts = Some(next_ts);
            cursor_seq = Some(next_seq);
        }
        assert_eq!(collected_seqs.len() as u64, parsed_total);

        // 5. Flow packets drilldown + export.pcap with truncation header when limit=5
        let fp_req = Request::builder()
            .uri(format!("/api/v1/flows/{first_fid}/packets?limit=100"))
            .header(header::HOST, "127.0.0.1:7420")
            .body(Body::empty())
            .unwrap();
        let fp_resp = app.clone().oneshot(fp_req).await.unwrap();
        assert_eq!(fp_resp.status(), StatusCode::OK);
        let fp_buf = to_bytes(fp_resp.into_body(), 256 * 1024).await.unwrap();
        assert_eq!(&fp_buf[0..4], b"NCP1");
        assert!(u32::from_le_bytes(fp_buf[24..28].try_into().unwrap()) > 0);

        let exp_req = Request::builder()
            .uri(format!(
                "/api/v1/export.pcap?from={min_ts}&to={max_ts}&limit=5"
            ))
            .header(header::HOST, "127.0.0.1:7420")
            .body(Body::empty())
            .unwrap();
        let exp_resp = app.clone().oneshot(exp_req).await.unwrap();
        assert_eq!(exp_resp.status(), StatusCode::OK);
        assert_eq!(exp_resp.headers().get("X-NC-Truncated").unwrap(), "true");
        let exp_bytes = to_bytes(exp_resp.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(&exp_bytes[0..4], &[0xD4, 0xC3, 0xB2, 0xA1]);
        let exp_tmp = std::env::temp_dir().join(format!("nc_srv_exp_{}.pcap", std::process::id()));
        std::fs::write(&exp_tmp, &exp_bytes).unwrap();
        let mut rdr = PcapReader::open(&exp_tmp).unwrap();
        let mut exp_count = 0usize;
        while let Some(pkt) = rdr.next_packet().unwrap() {
            assert!(matches!(
                parse_packet(pkt.ts_us, pkt.wire_len, LinkType::Ethernet, pkt.data),
                ParseOutcome::Parsed(_)
            ));
            exp_count += 1;
        }
        assert_eq!(exp_count, 5);
        let _ = std::fs::remove_file(&exp_tmp);

        // 6. Concurrency hygiene: 32 overlapping /buckets + /packets requests bounded cleanly
        let mut futs = Vec::new();
        for i in 0..32 {
            let app_clone = app.clone();
            let uri = if i % 2 == 0 {
                format!("/api/v1/buckets?from={min_ts}&to={max_ts}")
            } else {
                format!("/api/v1/packets?from={min_ts}&to={max_ts}&limit=10")
            };
            futs.push(tokio::spawn(async move {
                let req = Request::builder()
                    .uri(&uri)
                    .header(header::HOST, "127.0.0.1:7420")
                    .body(Body::empty())
                    .unwrap();
                app_clone.oneshot(req).await.unwrap().status()
            }));
        }
        for h in futs {
            let st = h.await.unwrap();
            assert!(
                st == StatusCode::OK || st == StatusCode::SERVICE_UNAVAILABLE,
                "unexpected status {st}"
            );
        }

        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(store_path.with_extension("nagg"));
        let _ = std::fs::remove_file(store_path.with_extension("nflw"));
    }

    #[tokio::test]
    async fn incidents_endpoint_filters_and_honors_etag_and_status_detector() {
        let app = build_router(sample_state(true), None);

        let st_req = Request::builder()
            .uri("/api/v1/status")
            .header(header::HOST, "127.0.0.1:7420")
            .body(Body::empty())
            .unwrap();
        let st_resp = app.clone().oneshot(st_req).await.unwrap();
        assert_eq!(st_resp.status(), StatusCode::OK);
        let st_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(st_resp.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(st_json["detector"]["warmup_done"], true);
        assert_eq!(st_json["detector"]["capture_mode"], "bidirectional");
        assert_eq!(st_json["detector"]["incident_count"], 2);

        let uri = "/api/v1/incidents?kind=syn_flood";
        let req = Request::builder()
            .uri(uri)
            .header(header::HOST, "127.0.0.1:7420")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let etag = resp
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16 * 1024).await.unwrap()).unwrap();
        assert_eq!(json["total_incidents"], 2);
        assert_eq!(json["incidents"].as_array().unwrap().len(), 1);
        assert_eq!(json["incidents"][0]["kind"], "syn_flood");
        assert_eq!(json["caveat"], "heuristic marker, not attack attribution");

        let req_304 = Request::builder()
            .uri(uri)
            .header(header::HOST, "127.0.0.1:7420")
            .header(header::IF_NONE_MATCH, etag)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(req_304).await.unwrap().status(),
            StatusCode::NOT_MODIFIED
        );
    }

    #[tokio::test]
    async fn embedded_ui_fallback_serves_index_and_js() {
        let app = build_router(sample_state(true), None);
        for (uri, ct_sub) in [("/", "text/html"), ("/app.js", "javascript")] {
            let req = Request::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:7420")
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "uri={uri}");
            let ct = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(
                ct.contains(ct_sub),
                "unexpected content-type {ct} for {uri}"
            );
        }
    }

    #[test]
    fn committed_ncb1_web_fixtures_match_rust_encoder() {
        for count in [0usize, 1, 3, 17] {
            let path = repo_path(&format!("web/testdata/ncb1_count_{count}.bin"));
            let committed = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("missing fixture {}: {e}", path.display()));
            let buckets: Vec<Bucket1s> = (0..count)
                .map(|i| Bucket1s {
                    ts_us: 1_766_534_400_000_000 + (i as u64) * 2 * RES_1S_US,
                    bytes: 120_000 + i as u64 * 7_777,
                    packets: 1_000 + i as u32 * 111,
                    syn: (i as u32) * 5,
                    rst: ((i % 4) * 2) as u32,
                    retx: 0,
                    rtt_p50_us: 0,
                    rtt_p99_us: 0,
                    rtt_min_us: u32::MAX,
                    rtt_max_us: 0,
                    rtt_sum_us: 0,
                    rtt_count: 0,
                    drops: 0,
                    peak_1ms_pps: 10_000 + i as u32 * 5_000,
                })
                .collect();
            let generated = encode_ncb1(
                &buckets,
                1_766_534_400_000_000,
                RES_1S_US,
                0,
                1_766_534_500_000_000,
            )
            .unwrap();
            assert_eq!(committed.as_slice(), generated.as_ref());
        }
    }
}
