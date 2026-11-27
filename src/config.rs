use anyhow::Result;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Keys {
    #[serde(default)]
    pub fofa: FofaKeys,
    #[serde(default)]
    pub shodan: ShodanKeys,
    #[serde(default)]
    pub censys: CensysKeys,
    #[serde(default)]
    pub netlas: NetlasKeys,
    #[serde(default)]
    pub criminalip: CriminalIpKeys,
    #[serde(default)]
    pub zoomeye: ZoomEyeKeys,
    #[serde(default)]
    pub securitytrails: SecurityTrailsKeys,
    #[serde(default)]
    pub virustotal: VirusTotalKeys,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FofaKeys {
    pub email: Option<String>,
    pub key: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ShodanKeys {
    pub key: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CensysKeys {
    pub id: Option<String>,
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NetlasKeys {
    pub key: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CriminalIpKeys {
    pub key: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ZoomEyeKeys {
    pub key: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SecurityTrailsKeys {
    pub key: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct VirusTotalKeys {
    pub key: Option<String>,
}

impl Keys {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let resolved = match path {
            Some(p) => p.to_path_buf(),
            None => match default_path() {
                Some(p) => p,
                None => return Ok(Keys::default()),
            },
        };
        if !resolved.exists() {
            return Ok(Keys::default());
        }
        let text = std::fs::read_to_string(&resolved)?;
        let keys: Keys = toml::from_str(&text)?;
        Ok(keys)
    }
}

pub fn default_path() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("whereorigin").join("keys.toml"))
}
