use std::env;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use url::Url;

#[derive(Parser, Debug)]
#[command(name = "tetherd", version, about = "Personal Linux remote MCP daemon")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the MCP HTTP daemon (default)
    Serve,
    /// Check environment, dependencies, and configuration
    Doctor,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub base_url: String,
    pub host: String,
    pub port: u16,
    pub root: PathBuf,
    pub staging_dir: PathBuf,
    pub state_dir: PathBuf,
    pub owner_email: String,
    pub google_client_id: String,
    pub google_client_secret: String,
    pub allowed_redirect_patterns: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub sandbox_root: bool,
    pub disable_shell: bool,
    pub read_only: bool,
    pub max_concurrent_conversions: usize,
}

fn env_var(suffix: &str) -> Option<String> {
    for prefix in ["TETHERD_", "LINUX_MCP_"] {
        if let Ok(val) = env::var(format!("{prefix}{suffix}")) {
            if !val.trim().is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn env_bool(suffix: &str, default: bool) -> bool {
    match env_var(suffix).as_deref() {
        Some("1" | "true" | "TRUE" | "yes" | "YES") => true,
        Some("0" | "false" | "FALSE" | "no" | "NO") => false,
        _ => default,
    }
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" {
        return home_dir();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    PathBuf::from(raw)
}

pub fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

pub fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and never fails.
    unsafe { libc::geteuid() }
}

pub fn default_staging_dir() -> PathBuf {
    env::temp_dir().join(format!("tetherd-{}", current_uid()))
}

pub fn default_state_dir() -> PathBuf {
    if let Some(state) = env::var_os("XDG_STATE_HOME") {
        if !state.is_empty() {
            return PathBuf::from(state).join("tetherd");
        }
    }
    home_dir().join(".local").join("state").join("tetherd")
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let base_url = env_var("BASE_URL")
            .ok_or("Missing TETHERD_BASE_URL (or LINUX_MCP_BASE_URL)")?
            .trim_end_matches('/')
            .to_string();
        let parsed = Url::parse(&base_url).map_err(|e| format!("Invalid BASE_URL: {e}"))?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !matches!(parsed.path(), "" | "/")
        {
            return Err("BASE_URL must be an HTTPS origin without a path".into());
        }

        let owner_email = env_var("OWNER_EMAIL")
            .ok_or("Missing TETHERD_OWNER_EMAIL (or LINUX_MCP_OWNER_EMAIL)")?
            .trim()
            .to_lowercase();
        if !owner_email.contains('@') {
            return Err("OWNER_EMAIL must be a valid email address".into());
        }

        let google_client_id = env_var("GOOGLE_CLIENT_ID")
            .ok_or("Missing TETHERD_GOOGLE_CLIENT_ID (or LINUX_MCP_GOOGLE_CLIENT_ID)")?;
        let google_client_secret = env_var("GOOGLE_CLIENT_SECRET")
            .ok_or("Missing TETHERD_GOOGLE_CLIENT_SECRET (or LINUX_MCP_GOOGLE_CLIENT_SECRET)")?;

        let root_raw = env_var("ROOT").unwrap_or_else(|| "~".into());
        let root = std::fs::canonicalize(expand_tilde(&root_raw))
            .map_err(|e| format!("ROOT directory '{root_raw}' is not accessible: {e}"))?;
        if !root.is_dir() {
            return Err("ROOT must be an existing directory".into());
        }

        let staging_dir = env_var("STAGING_DIR")
            .map(|s| expand_tilde(&s))
            .unwrap_or_else(default_staging_dir);
        let state_dir = env_var("STATE_DIR")
            .map(|s| expand_tilde(&s))
            .unwrap_or_else(default_state_dir);

        let host = env_var("HOST").unwrap_or_else(|| "127.0.0.1".into());
        let port = env_var("PORT")
            .as_deref()
            .map(|p| p.parse::<u16>().map_err(|e| format!("Invalid PORT: {e}")))
            .transpose()?
            .unwrap_or(8765);

        let allowed_redirect_patterns = match env_var("ALLOWED_REDIRECT_URIS") {
            Some(list) => list
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            None => {
                let mut defaults = Vec::new();
                for suffix in ["", "-sandbox", "-test"] {
                    for kind in ["r", "a"] {
                        defaults.push(format!(
                            "https://oauth-redirect{suffix}.googleusercontent.com/{kind}/*"
                        ));
                    }
                }
                defaults
            }
        };

        let mut allowed_origins = vec![base_url.clone(), "https://gemini.google.com".into()];
        if let Some(extra) = env_var("ALLOWED_ORIGINS") {
            for item in extra.split(',') {
                let trimmed = item.trim();
                if !trimmed.is_empty() && !allowed_origins.iter().any(|o| o == trimmed) {
                    allowed_origins.push(trimmed.to_string());
                }
            }
        }

        let max_concurrent_conversions = env_var("MAX_CONVERSIONS")
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(2);

        Ok(Self {
            base_url,
            host,
            port,
            root,
            staging_dir,
            state_dir,
            owner_email,
            google_client_id,
            google_client_secret,
            allowed_redirect_patterns,
            allowed_origins,
            sandbox_root: env_bool("SANDBOX_ROOT", false),
            disable_shell: env_bool("DISABLE_SHELL", false),
            read_only: env_bool("READ_ONLY", false),
            max_concurrent_conversions,
        })
    }

    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn redirect_uri_allowed(&self, uri: &str) -> bool {
        self.allowed_redirect_patterns.iter().any(|pat| {
            if let Some(prefix) = pat.strip_suffix('*') {
                uri.starts_with(prefix)
            } else {
                uri == pat
            }
        })
    }
}
