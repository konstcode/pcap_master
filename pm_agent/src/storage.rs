//! On-disk layout shared by capture (writes pcaps), index (reads pcaps, writes indexes)
//! and control (reads both to answer host requests).
//!
//! ```text
//! <root>/captures/<id>.pcap
//! <root>/index/<id>.idx
//! <root>/config/index.toml     protocol definition and index template
//! ```

use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Storage {
    root: PathBuf,
}

impl Storage {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Create the directory tree if it does not exist yet.
    pub async fn init(&self) -> std::io::Result<()> {
        tokio::fs::create_dir_all(self.captures_dir()).await?;
        tokio::fs::create_dir_all(self.index_dir()).await?;
        tokio::fs::create_dir_all(self.config_dir()).await?;
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn captures_dir(&self) -> PathBuf {
        self.root.join("captures")
    }

    pub fn index_dir(&self) -> PathBuf {
        self.root.join("index")
    }

    pub fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }

    /// The active index configuration, kept across restarts.
    pub fn index_config_path(&self) -> PathBuf {
        self.config_dir().join("index.toml")
    }

    /// How captures are kept, as the host last set it.
    pub fn capture_settings_path(&self) -> PathBuf {
        self.config_dir().join("capture.toml")
    }

    /// The next capture id, kept so ids are never reused, even after old captures are
    /// deleted.
    pub fn next_capture_id_path(&self) -> PathBuf {
        self.captures_dir().join("next_id")
    }

    pub fn capture_path(&self, id: &str) -> PathBuf {
        self.captures_dir().join(format!("{id}.pcap"))
    }

    pub fn index_path(&self, id: &str) -> PathBuf {
        self.index_dir().join(format!("{id}.idx"))
    }

    /// Ids of the capture files, in ascending order. Other files are ignored. Blocking.
    pub fn capture_ids(&self) -> std::io::Result<Vec<u64>> {
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(self.captures_dir())? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "pcap")
                && let Some(id) = path.file_stem().and_then(|s| s.to_str()?.parse().ok())
            {
                ids.push(id);
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }
}

/// Write `bytes` to a temporary file next to `path`, sync it and rename it over `path`, so
/// a crash leaves either the old or the new content.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let temporary = path.with_extension("tmp");
    let write = || {
        let mut file = std::fs::File::create(&temporary)?;
        std::io::Write::write_all(&mut file, bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })
}
