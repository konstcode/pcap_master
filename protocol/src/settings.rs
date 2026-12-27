//! Agent settings the host controls.

use serde::{Deserialize, Serialize};

/// How an agent keeps its captures. The default keeps every capture, in one file per
/// recording.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSettings {
    /// Delete finished captures (and their indexes) this many seconds after they were
    /// last written. `None` keeps them.
    pub keep_for_secs: Option<u64>,
    /// While recording, start a new capture file before one grows past this many bytes,
    /// like tcpdump's `-C`. `None` keeps one file per recording.
    pub max_file_bytes: Option<u64>,
}

/// Smallest [`CaptureSettings::max_file_bytes`]: room for the largest packet the agent
/// records (256 KiB) several times over.
pub const MIN_FILE_BYTES: u64 = 1024 * 1024;

impl CaptureSettings {
    pub fn validate(&self) -> Result<(), String> {
        if self.keep_for_secs == Some(0) {
            return Err("keep_for_secs must be at least 1".into());
        }
        if let Some(max) = self.max_file_bytes
            && max < MIN_FILE_BYTES
        {
            return Err(format!("max_file_bytes must be at least {MIN_FILE_BYTES}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_limits() {
        assert!(CaptureSettings::default().validate().is_ok());
        let settings = |keep_for_secs, max_file_bytes| CaptureSettings {
            keep_for_secs,
            max_file_bytes,
        };
        assert!(
            settings(Some(3600), Some(MIN_FILE_BYTES))
                .validate()
                .is_ok()
        );
        assert!(settings(Some(0), None).validate().is_err());
        assert!(settings(None, Some(MIN_FILE_BYTES - 1)).validate().is_err());
    }
}
