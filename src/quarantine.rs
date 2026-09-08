//! Content-addressed quarantine for sample bytes on the `crucible_data` volume (`/data`).
//!
//! A stored sample's bytes are written under `<root>/<aa>/<sha256>` where `aa` is the first two hex
//! characters of the digest (a simple fan-out so one directory never holds millions of entries).
//! The bytes are written ONCE (content-addressed: identical samples collapse to one object) and are
//! ALWAYS treated as inert data — they are read for re-analysis only, NEVER executed, never marked
//! executable, never decompressed by anything in this crate.
//!
//! The digest is validated as 64 lowercase hex chars before it ever touches the filesystem, so a
//! caller-supplied `sha256` (e.g. the one in `GET /api/sample/{sha256}`) cannot traverse out of the
//! quarantine root.

use std::path::{Path, PathBuf};

/// The on-disk quarantine. Cheap to clone (just the root path).
#[derive(Clone, Debug)]
pub struct Quarantine {
    root: PathBuf,
}

impl Quarantine {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Quarantine { root: root.into() }
    }

    /// The fan-out directory + final object path for a digest. `None` if `sha256` is not a clean
    /// 64-char lowercase hex string (defends against path traversal on a caller-supplied digest).
    fn paths(&self, sha256: &str) -> Option<(PathBuf, PathBuf)> {
        if !is_sha256(sha256) {
            return None;
        }
        let dir = self.root.join(&sha256[..2]);
        let file = dir.join(sha256);
        Some((dir, file))
    }

    /// Store the sample bytes under their content address. Idempotent: if the object already
    /// exists (same content), this is a no-op. Writes to a temp file then renames so a reader never
    /// observes a partial object. Returns the stored object path on success.
    pub async fn store(&self, sha256: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
        let (dir, file) = self
            .paths(sha256)
            .ok_or_else(|| invalid("refusing to store non-hex digest"))?;
        if tokio::fs::try_exists(&file).await.unwrap_or(false) {
            return Ok(file);
        }
        tokio::fs::create_dir_all(&dir).await?;
        let tmp = dir.join(format!("{sha256}.tmp"));
        tokio::fs::write(&tmp, bytes).await?;
        // Rename is atomic within a directory; if a concurrent writer beat us, the content is
        // identical anyway (content-addressed), so an overwrite is harmless.
        tokio::fs::rename(&tmp, &file).await?;
        Ok(file)
    }

    /// Read back a quarantined sample's bytes, if present. Used to re-derive the full finding list
    /// on the detail view (the bytes are inert input to the analyzer — never executed).
    pub async fn load(&self, sha256: &str) -> Option<Vec<u8>> {
        let (_, file) = self.paths(sha256)?;
        tokio::fs::read(&file).await.ok()
    }

    /// The configured quarantine root (for diagnostics / the console footer).
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// True for a 64-character lowercase hex string (a SHA-256 digest).
fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn invalid(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, msg.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_hex_digest() {
        assert!(is_sha256(&"a".repeat(64)));
        assert!(!is_sha256("../../etc/passwd"));
        assert!(!is_sha256(&"A".repeat(64))); // uppercase rejected
        assert!(!is_sha256("short"));
    }

    #[tokio::test]
    async fn store_and_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("crucible-q-{}", crate::now_secs()));
        let q = Quarantine::new(&dir);
        let bytes = b"inert sample bytes";
        let sha = crate::engine::content_hash(bytes);
        let path = q.store(&sha, bytes).await.unwrap();
        assert!(path.exists());
        assert_eq!(q.load(&sha).await.unwrap(), bytes);
        // Idempotent second store.
        q.store(&sha, bytes).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn load_rejects_traversal() {
        let q = Quarantine::new(std::env::temp_dir());
        assert!(q.load("../../../etc/passwd").await.is_none());
    }
}
