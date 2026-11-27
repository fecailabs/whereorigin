use anyhow::{Context, Result};
use serde_json::Value;
use std::time::Duration;

pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";

#[derive(Clone)]
pub struct Client {
    inner: reqwest::Client,
    timeout: Duration,
}

impl Client {
    pub fn new(timeout: Duration) -> Result<Self> {
        let inner = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(timeout)
            .danger_accept_invalid_certs(true)
            .pool_max_idle_per_host(8)
            .build()
            .context("failed to build http client")?;
        Ok(Self { inner, timeout })
    }

    pub fn raw(&self) -> &reqwest::Client {
        &self.inner
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub async fn get_text(&self, url: &str) -> Result<String> {
        let resp = self.inner.get(url).send().await?.error_for_status()?;
        Ok(resp.text().await?)
    }

    pub async fn get_json(&self, url: &str) -> Result<Value> {
        let resp = self.inner.get(url).send().await?.error_for_status()?;
        Ok(resp.json().await?)
    }
}
