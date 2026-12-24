//! Local HTTP query server (`axum` on `127.0.0.1` only).

use crate::ncb1::{MAX_BUCKETS_PER_FRAME, NCB1_FLAG_LIVE_EDGE, RES_1S_US, encode_ncb1};
use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::{RawQuery, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use nc_engine::pipeline::StoreSnapshot;
use nc_parse::{IgnoredProto, ParseError, TruncatedAt};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use tower_http::services::{ServeDir, ServeFile};

/// Shared lock-free server state pointing at the latest writer snapshot.
#[derive(Clone)]
pub struct AppState {
    pub snapshot: Arc<ArcSwap<StoreSnapshot>>,
    pub bound_port: u16,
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
                retryable: false,
            },
        }),
    )
        .into_response()
}

/// Builds the Axum router with Host/Origin security guards and `/api/v1` endpoints.
pub fn build_router(state: AppState, ui_dir: Option<PathBuf>) -> Router {
    let mut app = Router::new()
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/range", get(get_range))
        .route("/api/v1/buckets", get(get_buckets))
        .route("/api/{*rest}", get(api_not_found))
        .with_state(state.clone());

    if let Some(dir) = ui_dir {
        let index = dir.join("index.html");
        let service = ServeDir::new(dir).not_found_service(ServeFile::new(index));
        app = app.fallback_service(service);
    }

    app.layer(middleware::from_fn_with_state(state, security_middleware))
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
struct StatusResponse {
    mode: &'static str,
    done: bool,
    packets_read: u64,
    parsed: u64,
    ignored: ReasonCounts,
    truncated: ReasonCounts,
    malformed: ReasonCounts,
    clock_clamped: u64,
    ring_full_retries: u64,
    blocks: usize,
    bytes_on_disk: u64,
    min_ts_us: Option<u64>,
    max_ts_us: Option<u64>,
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
        packets_read: c.total_read,
        parsed: c.parsed_ok,
        ignored: build_reason_map(c.ignored_total(), &IgnoredProto::NAMES, &c.ignored),
        truncated: build_reason_map(c.truncated_total(), &TruncatedAt::NAMES, &c.truncated),
        malformed: build_reason_map(c.malformed_total(), &ParseError::NAMES, &c.malformed),
        clock_clamped: snap.clock_clamped,
        ring_full_retries: snap.ring_full_retries,
        blocks: snap.blocks.len(),
        bytes_on_disk: snap.bytes_on_disk,
        min_ts_us: snap.min_ts_us,
        max_ts_us: snap.max_ts_us,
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
    resolutions_us: [u64; 1],
}

async fn get_range(State(state): State<AppState>) -> Response {
    let snap = state.snapshot.load();
    let body = RangeResponse {
        min_ts_us: snap.min_ts_us,
        max_ts_us: snap.max_ts_us,
        sealed_before_ts_us: snap.sealed_before_ts_us,
        resolutions_us: [RES_1S_US],
    };
    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(body),
    )
        .into_response()
}

fn parse_buckets_query(raw: Option<&str>) -> Result<(u64, u64, Option<u32>), &'static str> {
    let qs = raw.ok_or("missing query string; expected ?from=<u64>&to=<u64>")?;
    let mut from: Option<u64> = None;
    let mut to: Option<u64> = None;
    let mut px: Option<u32> = None;

    for pair in qs.split('&').filter(|s| !s.is_empty()) {
        let Some((k, v)) = pair.split_once('=') else {
            return Err("malformed query parameter");
        };
        match k {
            "from" => {
                from = Some(v.parse::<u64>().map_err(|_| "invalid u64 for 'from'")?);
            }
            "to" => {
                to = Some(v.parse::<u64>().map_err(|_| "invalid u64 for 'to'")?);
            }
            "px" => {
                let parsed = v.parse::<u32>().map_err(|_| "invalid u32 for 'px'")?;
                if parsed == 0 {
                    return Err("'px' must be >= 1");
                }
                px = Some(parsed);
            }
            _ => {}
        }
    }

    let from = from.ok_or("missing required 'from' parameter")?;
    let to = to.ok_or("missing required 'to' parameter")?;
    if from > to {
        return Err("'from' must be <= 'to'");
    }
    Ok((from, to, px))
}

async fn get_buckets(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let (from, to, _px) = match parse_buckets_query(raw_query.as_deref()) {
        Ok(q) => q,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, "INVALID_QUERY", msg),
    };

    let snap = state.snapshot.load();
    let bucket_from = (from / RES_1S_US) * RES_1S_US;
    let start_idx = snap.buckets.partition_point(|b| b.ts_us < bucket_from);
    let end_idx = snap.buckets.partition_point(|b| b.ts_us <= to);
    let slice = &snap.buckets[start_idx..end_idx];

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

    let is_sealed = snap.sealed_before_ts_us > 0 && to <= snap.sealed_before_ts_us;
    let flags = if is_sealed { 0 } else { NCB1_FLAG_LIVE_EDGE };
    let payload = match encode_ncb1(slice, from, RES_1S_US, flags, snap.sealed_before_ts_us) {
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
        let etag = format!("\"ncb1-{from}-{to}-{}-{h:016x}\"", slice.len());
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
    use nc_engine::pipeline::{PipelineConfig, spawn_replay_pipeline};
    use nc_engine::rollup::Bucket1s;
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
            min_ts_us: Some(1_766_534_400_000_000),
            max_ts_us: Some(1_766_534_402_000_000),
            sealed_before_ts_us: if done { 1_766_534_402_000_001 } else { 0 },
            ..StoreSnapshot::default()
        };
        snap.counters.parsed_ok = 39;
        AppState {
            snapshot: Arc::new(ArcSwap::from_pointee(snap)),
            bound_port: 7420,
        }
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
    async fn bad_buckets_query_returns_400_json_envelope() {
        let app = build_router(sample_state(true), None);
        for uri in [
            "/api/v1/buckets",
            "/api/v1/buckets?from=200&to=100",
            "/api/v1/buckets?from=abc&to=100",
            "/api/v1/buckets?from=0&to=100&px=0",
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
            .unwrap();
        assert!(cc.contains("immutable"));
        let etag = resp
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();

        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(&bytes[0..4], b"NCB1");
        let count = u32::from_le_bytes(bytes[24..28].try_into().unwrap()) as usize;
        assert_eq!(count, 3);

        // Verify align8 offsets and decoded column sums match status.parsed
        let mut off = 40usize;
        assert_eq!(off % 8, 0);
        off = crate::ncb1::align8(off + count * 8); // bytes
        let dt_off = off;
        off = crate::ncb1::align8(off + count * 4);
        let pkts_off = off;
        assert_eq!(dt_off % 8, 0);
        assert_eq!(pkts_off % 8, 0);

        let mut total_pkts = 0u64;
        for i in 0..count {
            let p = u32::from_le_bytes(
                bytes[pkts_off + i * 4..pkts_off + (i + 1) * 4]
                    .try_into()
                    .unwrap(),
            );
            total_pkts += u64::from(p);
        }
        assert_eq!(total_pkts, 39);

        // Conditional request -> 304
        let req_304 = Request::builder()
            .uri(uri)
            .header(header::HOST, "127.0.0.1:7420")
            .header(header::IF_NONE_MATCH, etag)
            .body(Body::empty())
            .unwrap();
        let resp_304 = app.oneshot(req_304).await.unwrap();
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);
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
    async fn end_to_end_pipeline_plus_api_bucket_sum_matches_status_parsed() {
        let pcap_path = repo_path("testdata/synth_mixed.pcap");
        let store_path =
            std::env::temp_dir().join(format!("nc_app_e2e_{}.nchr", std::process::id()));
        let mut handle = spawn_replay_pipeline(PipelineConfig {
            pcap_path,
            store_path: store_path.clone(),
            ring_capacity: 64,
            full_policy: nc_engine::pipeline::FullPolicy::Block,
        })
        .unwrap();
        let snap = handle.wait().unwrap();
        assert!(snap.done);

        let state = AppState {
            snapshot: Arc::clone(&handle.snapshot),
            bound_port: 7420,
        };
        let app = build_router(state, None);

        let status_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .header(header::HOST, "127.0.0.1:7420")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(status_resp.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let parsed = status_json["parsed"].as_u64().unwrap();
        let min_ts = status_json["min_ts_us"].as_u64().unwrap();
        let max_ts = status_json["max_ts_us"].as_u64().unwrap();

        let b_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/buckets?from={min_ts}&to={max_ts}"))
                    .header(header::HOST, "127.0.0.1:7420")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(b_resp.status(), StatusCode::OK);
        let bytes = to_bytes(b_resp.into_body(), 1024 * 1024).await.unwrap();
        let count = u32::from_le_bytes(bytes[24..28].try_into().unwrap()) as usize;
        let pkts_off = 40 + crate::ncb1::align8(count * 8) + crate::ncb1::align8(count * 4);
        let mut sum_pkts = 0u64;
        for i in 0..count {
            sum_pkts += u64::from(u32::from_le_bytes(
                bytes[pkts_off + i * 4..pkts_off + (i + 1) * 4]
                    .try_into()
                    .unwrap(),
            ));
        }
        assert_eq!(sum_pkts, parsed);
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn committed_ncb1_web_fixtures_match_rust_encoder() {
        for count in [0usize, 1, 3, 17] {
            let buckets: Vec<Bucket1s> = (0..count)
                .map(|i| Bucket1s {
                    ts_us: 1_766_534_400_000_000 + (i as u64) * 2 * RES_1S_US,
                    bytes: 120_000 + (i as u64) * 7_777,
                    packets: 1_000 + (i as u32) * 111,
                    syn: (i as u32) * 5,
                    rst: (i as u32 % 4) * 2,
                    retx: 0,
                    rtt_p50_us: 0,
                    rtt_p99_us: 0,
                    rtt_min_us: u32::MAX,
                    rtt_max_us: 0,
                    rtt_sum_us: 0,
                    rtt_count: 0,
                    drops: 0,
                    peak_1ms_pps: 10_000 + (i as u32) * 5_000,
                })
                .collect();
            let expected = encode_ncb1(
                &buckets,
                1_766_534_400_000_000,
                RES_1S_US,
                0,
                1_766_534_500_000_000,
            )
            .unwrap();
            let fixture_path = repo_path(&format!("web/testdata/ncb1_count_{count}.bin"));
            let actual = std::fs::read(&fixture_path)
                .unwrap_or_else(|e| panic!("missing fixture {}: {e}", fixture_path.display()));
            assert_eq!(
                actual.as_slice(),
                expected.as_ref(),
                "fixture mismatch for count={count}"
            );
        }
    }

    #[test]
    #[ignore = "run manually to regenerate web/testdata/ncb1_count_*.bin fixtures"]
    fn write_ncb1_web_fixtures() {
        let dir = repo_path("web/testdata");
        std::fs::create_dir_all(&dir).unwrap();
        for count in [0usize, 1, 3, 17] {
            let buckets: Vec<Bucket1s> = (0..count)
                .map(|i| Bucket1s {
                    ts_us: 1_766_534_400_000_000 + (i as u64) * 2 * RES_1S_US,
                    bytes: 120_000 + (i as u64) * 7_777,
                    packets: 1_000 + (i as u32) * 111,
                    syn: (i as u32) * 5,
                    rst: (i as u32 % 4) * 2,
                    retx: 0,
                    rtt_p50_us: 0,
                    rtt_p99_us: 0,
                    rtt_min_us: u32::MAX,
                    rtt_max_us: 0,
                    rtt_sum_us: 0,
                    rtt_count: 0,
                    drops: 0,
                    peak_1ms_pps: 10_000 + (i as u32) * 5_000,
                })
                .collect();
            let bytes = encode_ncb1(
                &buckets,
                1_766_534_400_000_000,
                RES_1S_US,
                0,
                1_766_534_500_000_000,
            )
            .unwrap();
            std::fs::write(dir.join(format!("ncb1_count_{count}.bin")), &bytes).unwrap();
        }
    }
}
