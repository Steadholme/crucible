# Crucible

File detonation / upload threat analysis for the Steadholme sovereign-infra estate.

Crucible accepts a file (from a service client or pasted into the console), runs **static
heuristic analysis** over the bytes, and returns a `clean | suspicious | malicious` verdict with the
findings that drove it. Sample bytes are stored **content-addressed** in a quarantine volume keyed by
their SHA-256. Crucible is `axum`-based, internal-only behind the Sluice gateway, and links **no
OpenSSL** (sqlx → rustls, audit → raw plaintext TCP to Watchtower).

- Subdomain: `detonate.w33d.xyz`
- Internal port: `9320`
- Database: `crucible` (portable standard SQL; in-memory default)
- Volume: `crucible_data` mounted at `/data` (quarantined sample bytes, content-addressed)

## Surfaces (route split at the gateway)

| Path | Auth | Purpose |
|------|------|---------|
| `GET /healthz` | none | Liveness (container HEALTHCHECK). |
| `GET /` | SSO (`X-Auth-*`) | Console: recent samples, stats, paste-to-scan, IOC list + add form. |
| `POST /scan` | SSO + CSRF | Console paste-hex/text scan (reuses the engine). |
| `POST /iocs` | SSO + CSRF | Add a known-bad hash to the local IOC table. |
| `GET /api/sample/{sha256}` | SSO | JSON sample detail (stored row + re-derived findings). |
| `POST /api/scan` | **own Bearer** | Public service API — Corvid / Aperture / Eddy submit uploads. |

`/api/scan` is `auth=public` at the gateway; Crucible authenticates it itself against
`CRUCIBLE_SERVICE_TOKEN` (constant-time compare). Every other route is `auth=sso`: the gateway strips
inbound `X-Auth-*` and injects the verified identity, which Crucible trusts.

### `POST /api/scan`

`multipart/form-data` (the `file` field) **or** a raw request body. Optional headers:
`X-Crucible-Source` (submitter label), `X-Crucible-Filename` (for the raw-body path).

```bash
curl -H "Authorization: Bearer $CRUCIBLE_SERVICE_TOKEN" \
     -H "X-Crucible-Filename: invoice.pdf.exe" \
     --data-binary @sample.bin https://detonate.w33d.xyz/api/scan
```

Response:

```json
{
  "sha256": "…", "type": "pe-executable", "size": 4096,
  "entropy": 7.55, "verdict": "malicious", "score": 100.0, "cached": false,
  "findings": [{ "type": "known_signature", "severity": "critical", "detail": "…" }]
}
```

Identical resubmissions are **deduplicated** by SHA-256 and return the cached verdict
(`"cached": true`) without re-storing.

## Static analysis (honest v1)

The verdict is computed entirely from reading the bytes — they are treated as **inert data** the
whole way through:

- SHA-256 content hash + size
- magic-byte type detection (PE / ELF / Mach-O / PDF / OLE / ZIP / images / scripts …)
- Shannon entropy (packing / encryption signal)
- embedded printable-string extraction
- read-only ZIP central-directory listing (entry count + sizes; a decompression-bomb shape is
  flagged **without ever decompressing**)
- script / macro heuristics (PowerShell downloaders, VBA auto-exec markers, PDF `/JavaScript` /
  `/OpenAction` / `/Launch`, deceptive double extensions)
- the EICAR known-bad test signature
- hash-reputation lookup against the local `iocs` table (a match is decisive → malicious)

Findings are summed into a 0–100 score and banded into the verdict; any `critical` finding (IOC hash
hit or known signature) forces `malicious`.

## Deferred (intentionally NOT in v1)

Crucible **never executes, detonates, or decompresses** a sample. The following are explicitly out of
scope for this build and belong to a separate, future isolation layer so they can never destabilize
the live host:

- **Dynamic execution / real detonation** — no sandbox, no microVM, no behavioral tracing. A sample
  that only reveals itself at runtime can pass as `clean` here.
- **Archive extraction / recursive unpacking** — archives are *listed*, never expanded (no
  extraction-bomb surface).
- **Any privileged / kernel / namespace isolation** — no seccomp/cgroup/VM orchestration. The
  orchestrator must NOT grant Crucible privileged capabilities; it is a read-only static analyzer.

## Configuration

| Env | Default | Meaning |
|-----|---------|---------|
| `BIND_ADDR` | `0.0.0.0:9320` | Listen address. |
| `CRUCIBLE_STORE` | `memory` | `memory` or `postgres`. |
| `CRUCIBLE_DATABASE_URL` / `DATABASE_URL` | — | Required when `CRUCIBLE_STORE=postgres`. |
| `CRUCIBLE_DATA_DIR` | `/data` | Quarantine root (content-addressed). |
| `CRUCIBLE_SERVICE_TOKEN` | dev token | Bearer token guarding `POST /api/scan`. |
| `MAX_UPLOAD` | `67108864` | Hard cap on an analyzed sample (bytes). |
| `AUDIT_ENABLED` / `WATCHTOWER_URL` / `AUDIT_INGEST_TOKEN` | off | Non-blocking Watchtower audit. |

Boots **zero-config** on the in-memory store. A `malicious` verdict emits a non-blocking
`crucible.malicious` audit event (content hash + verdict only — never the sample bytes).

## Frontend (v2, 2026-09-08)

The console follows the shared Steadholme v2 system implemented from the Figma
file `dG5QPPj6SprOfEoL2CNZ5H` (Crucible, ember accent). `/assets/crucible-20260908.css`
is `crates/odyssey`'s canonical layer, then this repo's `static/service.css`;
bump the date in `src/handlers/mod.rs` (`APP_CSS_PATH`) and in `tests/scan_flow.rs`
together when the CSS changes.

Every page renders through `page(title, active, theme, email, body)`, which fills
the theme attributes, the stylesheet, the footer and the app bar — the app bar
last, so the one caller-supplied chrome value can never be re-scanned as a
template marker. The theme comes from the `__Secure-theme` cookie.

The console gained the three pages the design calls for, all read views over the
same store: `/samples` (search plus verdict chips, the full table with size and
the JSON link), `/iocs` (the hash list, the add form, and what a match does), and
`/api` (the two endpoints stated as definitions, with a request example). The
JSON sample endpoint keeps its path; `/sample/{sha256}` is the HTML view of the
same record, and it says plainly whether the findings were re-derived from
quarantined bytes or whether only the recorded counters remain.

Removing an IOC is new. It is CSRF-guarded exactly like adding one, and it
changes future scans only: a verdict already recorded against that hash is a
fact about a past submission and is never rewritten.

Several unit tests pin an FNV fingerprint of the rendered HTML. They are
characterization tests, not contracts — when the markup changes deliberately,
recompute the value from the failure output and check that the semantic
assertions beside it still describe the new markup.

`src/bin/crucible_fixture.rs` serves the console on 127.0.0.1:9134 from the
in-memory store with synthetic sample and IOC rows. The rows are metadata only;
no real sample is involved and nothing is ever executed.
