//! Capture settings the host sets, kept in `<data dir>/config/capture.toml`.

use anyhow::Context;
use protocol::CaptureSettings;
use tracing::{error, info};

use crate::storage::{Storage, write_atomic};

/// The saved settings. Missing means the defaults (keep everything, one file per
/// recording); an unreadable or invalid file is logged and the defaults are used, so
/// `Status` shows the host what the agent really does.
pub fn load(storage: &Storage) -> CaptureSettings {
    let path = storage.capture_settings_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return CaptureSettings::default(),
        Err(e) => {
            error!(path = %path.display(), error = %e, "cannot read capture settings, using defaults");
            return CaptureSettings::default();
        }
    };
    let parsed = toml::from_str::<CaptureSettings>(&text)
        .map_err(|e| e.to_string())
        .and_then(|s| s.validate().map(|()| s));
    match parsed {
        Ok(settings) => {
            info!(?settings, "capture settings loaded");
            settings
        }
        Err(e) => {
            error!(path = %path.display(), error = %e, "capture settings are invalid, using defaults");
            CaptureSettings::default()
        }
    }
}

pub fn save(storage: &Storage, settings: &CaptureSettings) -> anyhow::Result<()> {
    let text = toml::to_string(settings)?;
    write_atomic(&storage.capture_settings_path(), text.as_bytes())
        .context("cannot save the capture settings")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_settings_load_again() {
        let dir = std::env::temp_dir().join(format!("pm_agent_settings_{}", std::process::id()));
        let storage = Storage::new(&dir);
        std::fs::create_dir_all(storage.config_dir()).unwrap();
        assert_eq!(load(&storage), CaptureSettings::default());

        let settings = CaptureSettings {
            keep_for_secs: Some(86_400),
            max_file_bytes: Some(100_000_000),
        };
        save(&storage, &settings).unwrap();
        assert_eq!(load(&storage), settings);

        std::fs::write(storage.capture_settings_path(), "max_file_bytes = 1").unwrap();
        assert_eq!(load(&storage), CaptureSettings::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
