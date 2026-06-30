//! End-to-end flow over the real router (in-memory store, no DB, no `/data` requirement beyond the
//! temp quarantine), driven in-process via `tower::oneshot` — the estate's standard test seam.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use crucible::config::DEFAULT_SERVICE_TOKEN;
use tower::ServiceExt;

fn app() -> axum::Router {
    crucible::app(crucible::build_dev_state())
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

const EICAR: &str = r#"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"#;

#[tokio::test]
async fn healthz_ok() {
    let resp = app()
        .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_string(resp).await, "ok");
}

#[tokio::test]
async fn scan_requires_service_token() {
    let resp = app()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan")
                .body(Body::from("hello"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));
}

#[tokio::test]
async fn scan_eicar_is_malicious_and_dedups() {
    let state = crucible::build_dev_state();
    let router = crucible::app(state);

    // First scan of the EICAR test string -> malicious, not cached.
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan")
                .header(header::AUTHORIZATION, format!("Bearer {DEFAULT_SERVICE_TOKEN}"))
                .header("x-crucible-source", "corvid")
                .body(Body::from(EICAR))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(json["verdict"], "malicious");
    assert_eq!(json["cached"], false);
    let sha = json["sha256"].as_str().unwrap().to_string();
    assert!(json["findings"].as_array().unwrap().iter().any(|f| f["type"] == "known_signature"));

    // Identical resubmission -> served from the dedup cache.
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan")
                .header(header::AUTHORIZATION, format!("Bearer {DEFAULT_SERVICE_TOKEN}"))
                .body(Body::from(EICAR))
                .unwrap(),
        )
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(json["verdict"], "malicious");
    assert_eq!(json["cached"], true);

    // SSO detail endpoint returns the stored row + re-derived findings.
    let resp = router
        .oneshot(
            Request::builder()
                .uri(format!("/api/sample/{sha}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(json["sha256"], sha);
    assert_eq!(json["verdict"], "malicious");
}

#[tokio::test]
async fn scan_benign_text_is_clean() {
    let resp = app()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan")
                .header(header::AUTHORIZATION, format!("Bearer {DEFAULT_SERVICE_TOKEN}"))
                .header("x-crucible-filename", "notes.txt")
                .body(Body::from("tuesday standup notes, nothing to see here\n"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(json["verdict"], "clean");
    assert_eq!(json["type"], "text");
}

#[tokio::test]
async fn empty_body_rejected() {
    let resp = app()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan")
                .header(header::AUTHORIZATION, format!("Bearer {DEFAULT_SERVICE_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn console_renders() {
    let resp = app()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_string(resp).await;
    assert!(html.contains("Crucible"));
    assert!(html.contains("Paste &amp; scan"));
    assert!(html.contains("Known-bad IOCs"));
}

#[tokio::test]
async fn detail_unknown_sample_404() {
    let resp = app()
        .oneshot(
            Request::builder()
                .uri(format!("/api/sample/{}", "a".repeat(64)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}
