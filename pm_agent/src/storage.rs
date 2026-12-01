//! On-disk layout shared by capture (writes pcaps), index (reads pcaps, writes indexes)
//! and control (reads both to answer host requests).
//!
//! ```text
//! <root>/captures/<id>.pcap
//! <root>/index/<id>.idx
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

    pub fn capture_path(&self, id: &str) -> PathBuf {
        self.captures_dir().join(format!("{id}.pcap"))
    }

    pub fn index_path(&self, id: &str) -> PathBuf {
        self.index_dir().join(format!("{id}.idx"))
    }
}
