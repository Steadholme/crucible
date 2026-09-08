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
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

const EICAR: &str = r#"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"#;

#[tokio::test]
async fn healthz_ok() {
    let resp = app()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_string(resp).await, "ok");
}

#[tokio::test]
async fn stylesheet_is_public_immutable_and_linked() {
    let router = app();
    let response = router
        .clone()
        .oneshot(
            Request::get("/assets/crucible-20260908.css")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=31536000, immutable"
    );
    assert_eq!(
        response
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    let html = body_string(
        router
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap(),
    )
    .await;
    assert!(html.contains("/assets/crucible-20260908.css"));
    assert!(!html.contains("<style>"));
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
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {DEFAULT_SERVICE_TOKEN}"),
                )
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
    assert!(json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["type"] == "known_signature"));

    // Identical resubmission -> served from the dedup cache.
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {DEFAULT_SERVICE_TOKEN}"),
                )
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
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {DEFAULT_SERVICE_TOKEN}"),
                )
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
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {DEFAULT_SERVICE_TOKEN}"),
                )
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

/// Adding then removing an IOC. Both writes are CSRF-guarded double submits, and removal only
/// changes what a FUTURE scan matches — it never rewrites a verdict already recorded.
#[tokio::test]
async fn ioc_add_then_remove_round_trip() {
    let router = app();
    let hash = "b".repeat(64);

    // The console page mints the CSRF token and sets the matching cookie.
    let page = router
        .clone()
        .oneshot(Request::builder().uri("/iocs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let cookie = page
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let token = cookie.split_once('=').unwrap().1.to_string();

    let post = |uri: &'static str, body: String, cookie: String| {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    };

    let added = router
        .clone()
        .oneshot(post(
            "/iocs",
            format!("csrf_token={token}&hash={hash}&label=synthetic"),
            cookie.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(added.status(), StatusCode::SEE_OTHER);

    let listed = router
        .clone()
        .oneshot(Request::builder().uri("/iocs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(body_string(listed).await.contains("synthetic"));

    // A removal without the cookie-matching token is refused.
    let forged = router
        .clone()
        .oneshot(post(
            "/iocs/remove",
            format!("csrf_token=wrong&hash={hash}"),
            cookie.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::BAD_REQUEST);

    let removed = router
        .clone()
        .oneshot(post(
            "/iocs/remove",
            format!("csrf_token={token}&hash={hash}"),
            cookie,
        ))
        .await
        .unwrap();
    assert_eq!(removed.status(), StatusCode::SEE_OTHER);

    let after = router
        .oneshot(Request::builder().uri("/iocs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(!body_string(after).await.contains("synthetic"));
}

/// The four console pages the app bar links to all render.
#[tokio::test]
async fn console_pages_render() {
    for (uri, marker) in [
        ("/samples", "Recorded samples"),
        ("/iocs", "Known-bad hashes"),
        ("/api", "POST /api/scan"),
    ] {
        let resp = app()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{uri} should render");
        assert!(body_string(resp).await.contains(marker), "{uri}");
    }
}
