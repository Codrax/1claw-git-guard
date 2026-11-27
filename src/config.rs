// settings.json: account, theme, recent repos. Key only with "remember me" (0600 on unix).

use crate::api::{DEFAULT_BASE_URL, KeyKind};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Settings {
    pub base_url: String,
    pub kind: KeyKind,
    pub dark: bool,
    pub seed: [u8; 3],
    pub remember: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub api_key: String,
    pub recent: Vec<String>,
    pub default_vault: String,
    pub history: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.into(),
            kind: KeyKind::User,
            dark: true,
            seed: [0xD8, 0x1B, 0x60],
            remember: false,
            api_key: String::new(),
            recent: vec![],
            default_vault: String::new(),
            history: true,
        }
    }
}

fn file() -> Option<PathBuf> {
    directories::ProjectDirs::from("co", "1claw", "git-guard").map(|d| d.config_dir().join("settings.json"))
}

impl Settings {
    pub fn load() -> Self {
        file().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(p) = file() else { return };
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let Ok(s) = serde_json::to_string_pretty(self) else { return };
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&p) {
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
                let _ = f.write_all(s.as_bytes());
            }
        }
        #[cfg(not(unix))]
        let _ = std::fs::write(p, s);
    }

    pub fn push_recent(&mut self, path: &str) {
        self.recent.retain(|p| p != path);
        self.recent.insert(0, path.to_string());
        self.recent.truncate(6);
    }
}
