//! Synthetic Crucible console for local UI review — in-memory store, temp quarantine, no egress.
//!
//! Seeds clearly synthetic sample rows and IOC hashes so the console, samples, IOC and sample
//! surfaces render exactly as the real handlers build them. No real malware is involved: the rows
//! are metadata only and nothing is ever executed. `main.rs` remains the only production entry.

use std::net::SocketAddr;

use crucible::model::{Ioc, Sample};
use crucible::store::Store;
use crucible::{app, build_dev_state, now_secs};

const LISTEN_ADDR: &str = "127.0.0.1:9134";

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let state = build_dev_state();
    if std::env::var("CRUCIBLE_FIXTURE").as_deref() != Ok("empty") {
        seed(&state).await;
    }

    let addr: SocketAddr = LISTEN_ADDR.parse().expect("fixed fixture address is valid");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|error| panic!("failed to bind fixture server at {addr}: {error}"));

    tracing::info!(%addr, "Crucible synthetic fixture listening");
    axum::serve(listener, app(state))
        .await
        .expect("fixture server");
}

async fn seed(state: &crucible::AppState) {
    let now = now_secs();
    let rows: [(&str, &str, i64, f64, &str, f64, i64, i64); 8] = [
        // filename, type, size, entropy, verdict, score, findings, age
        (
            "invoice.pdf.exe",
            "pe-executable",
            4_096,
            7.55,
            "malicious",
            100.0,
            4,
            7_200,
        ),
        (
            "q3-report.docm",
            "ole-document",
            61_440,
            6.21,
            "suspicious",
            55.0,
            2,
            10_800,
        ),
        (
            "logo.png",
            "png-image",
            18_204,
            4.12,
            "clean",
            0.0,
            0,
            18_000,
        ),
        (
            "setup_update.exe",
            "pe-executable",
            262_144,
            7.91,
            "malicious",
            92.0,
            3,
            90_000,
        ),
        (
            "minutes-2026-09.pdf",
            "pdf-document",
            122_880,
            5.02,
            "clean",
            0.0,
            0,
            100_000,
        ),
        (
            "deploy.ps1",
            "powershell-script",
            2_048,
            4.88,
            "suspicious",
            40.0,
            1,
            180_000,
        ),
        (
            "backup-notes.txt",
            "text",
            1_024,
            4.31,
            "clean",
            0.0,
            0,
            200_000,
        ),
        (
            "payroll.zip",
            "zip-archive",
            1_048_576,
            7.98,
            "malicious",
            88.0,
            3,
            260_000,
        ),
    ];

    for (index, (filename, file_type, size, entropy, verdict, score, findings, age)) in
        rows.iter().enumerate()
    {
        let sha256: String = format!("{index:02x}")
            .chars()
            .cycle()
            .take(64)
            .collect::<String>();
        let sample = Sample {
            id: format!("s_{index}"),
            sha256,
            filename: (*filename).to_string(),
            size: *size,
            file_type: (*file_type).to_string(),
            entropy: *entropy,
            verdict: (*verdict).to_string(),
            score: *score,
            findings: *findings,
            submitted_by: "ada@w33d.xyz".to_string(),
            created_at: now - age,
        };
        state
            .store
            .create_sample(&sample)
            .await
            .expect("in-memory seed never fails");
    }

    for (index, (hash_seed, label, age)) in [
        ("fe", "Emotet dropper", 900_000),
        ("0b", "Qakbot loader", 1_600_000),
        ("de", "macro stager", 3_100_000),
        ("55", "ps1 downloader", 4_300_000),
    ]
    .iter()
    .enumerate()
    {
        let _ = index;
        let hash: String = hash_seed.chars().cycle().take(64).collect();
        state
            .store
            .add_ioc(&Ioc {
                hash,
                label: (*label).to_string(),
                created_at: now - age,
            })
            .await
            .expect("in-memory seed never fails");
    }
}
