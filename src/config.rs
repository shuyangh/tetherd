use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::permissions::{PermMode, PermissionPolicy};

#[derive(Parser, Debug)]
#[command(name = "tetherd", version, about = "Personal Linux remote MCP microkernel daemon")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the MCP HTTP daemon (default)
    Serve,
    /// Check environment, dependencies, plugins, and configuration
    Doctor,
}

#[derive(Clone, Debug, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct InlineMcpServerConfig {
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub cwd: Option<String>,
    pub url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub disabled: bool,
    /// "proxy" (default) or "direct" (promoted to top-level `<server>__<tool>`).
    #[serde(default)]
    pub expose: String,
    #[serde(default)]
    pub direct_tools: Vec<String>,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlFile {
    base_url: Option<String>,
    owner_email: Option<String>,
    root: Option<String>,
    #[serde(default)]
    server: ServerSection,
    #[serde(default)]
    oauth: OAuthSection,
    #[serde(default)]
    security: SecuritySection,
    #[serde(default)]
    permissions: PermissionsSection,
    #[serde(default)]
    plugins: PluginsSection,
    #[serde(default)]
    skills: SkillsSection,
    #[serde(default)]
    mcp_proxy: McpProxySection,
    #[serde(default)]
    mcp_servers: BTreeMap<String, InlineMcpServerConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerSection {
    host: Option<String>,
    port: Option<u16>,
    staging_dir: Option<String>,
    state_dir: Option<String>,
    max_conversions: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OAuthSection {
    google_client_id: Option<String>,
    google_client_secret: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionsSection {
    default: Option<String>,
    enforce_landlock: Option<bool>,
    #[serde(default)]
    paths: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecuritySection {
    sandbox_root: Option<bool>,
    disable_shell: Option<bool>,
    read_only: Option<bool>,
    allowed_redirect_uris: Option<Vec<String>>,
    allowed_origins: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginsSection {
    dirs: Option<Vec<String>>,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    deny: Vec<String>,
    /// Per-plugin configuration tables (`[plugins.config.<name>]`).
    #[serde(default)]
    config: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SkillsSection {
    dirs: Option<Vec<String>>,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    deny: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpProxySection {
    enabled: Option<bool>,
    trust_project_mcp: Option<bool>,
    idle_timeout_secs: Option<u64>,
    config_paths: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub config_file: PathBuf,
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
    pub permissions: PermissionPolicy,
    pub sandbox_root: bool,
    pub disable_shell: bool,
    pub read_only: bool,
    pub max_concurrent_conversions: usize,
    pub plugin_dirs: Vec<PathBuf>,
    pub plugin_allow: Vec<String>,
    pub plugin_deny: Vec<String>,
    pub plugin_configs: BTreeMap<String, serde_json::Value>,
    pub skill_dirs: Vec<PathBuf>,
    pub skill_allow: Vec<String>,
    pub skill_deny: Vec<String>,
    pub mcp_config_paths: Vec<PathBuf>,
    pub inline_mcp_servers: BTreeMap<String, InlineMcpServerConfig>,
    pub disable_mcp_proxy: bool,
    pub trust_project_mcp: bool,
    pub mcp_idle_timeout_secs: u64,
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

fn env_bool_opt(suffix: &str) -> Result<Option<bool>, String> {
    match env_var(suffix).as_deref() {
        None => Ok(None),
        Some("1" | "true" | "TRUE" | "yes" | "YES") => Ok(Some(true)),
        Some("0" | "false" | "FALSE" | "no" | "NO") => Ok(Some(false)),
        Some(bad) => Err(format!(
            "Invalid boolean value '{bad}' for TETHERD_{suffix}; use true/false or 1/0"
        )),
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

pub fn config_home() -> PathBuf {
    if let Some(cfg) = env::var_os("XDG_CONFIG_HOME") {
        if !cfg.is_empty() {
            return PathBuf::from(cfg);
        }
    }
    home_dir().join(".config")
}

pub fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and never fails.
    unsafe { libc::geteuid() }
}

pub fn default_config_file() -> PathBuf {
    config_home().join("tetherd").join("config.toml")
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

pub fn default_plugin_dirs() -> Vec<PathBuf> {
    vec![config_home().join("tetherd").join("plugins")]
}

pub fn default_skill_dirs() -> Vec<PathBuf> {
    vec![
        config_home().join("tetherd").join("skills"),
        home_dir().join(".agents").join("skills"),
    ]
}

pub fn default_mcp_config_paths() -> Vec<PathBuf> {
    let cfg = config_home();
    vec![
        cfg.join("tetherd").join("mcp.json"),
        cfg.join("mcp").join("mcp.json"),
    ]
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let explicit_config = env_var("CONFIG");
        let config_file = explicit_config
            .as_ref()
            .map(|s| expand_tilde(s))
            .unwrap_or_else(default_config_file);

        let toml_cfg: TomlFile = match fs::read_to_string(&config_file) {
            Ok(raw) => toml::from_str(&raw).map_err(|e| {
                let loc = e
                    .span()
                    .map(|sp| format!(" at byte {}..{}", sp.start, sp.end))
                    .unwrap_or_default();
                format!(
                    "Invalid TOML in {}{}: {}",
                    config_file.display(),
                    loc,
                    e.message()
                )
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && explicit_config.is_none() => {
                TomlFile::default()
            }
            Err(e) => {
                return Err(format!("Cannot read {}: {e}", config_file.display()));
            }
        };

        let base_url = env_var("BASE_URL")
            .or(toml_cfg.base_url)
            .ok_or("Missing base_url (set in config.toml or TETHERD_BASE_URL)")?
            .trim_end_matches('/')
            .to_string();
        let parsed = Url::parse(&base_url).map_err(|e| format!("Invalid base_url: {e}"))?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !matches!(parsed.path(), "" | "/")
        {
            return Err("base_url must be an HTTPS origin without a path".into());
        }

        let owner_email = env_var("OWNER_EMAIL")
            .or(toml_cfg.owner_email)
            .ok_or("Missing owner_email (set in config.toml or TETHERD_OWNER_EMAIL)")?
            .trim()
            .to_lowercase();
        if !owner_email.contains('@') {
            return Err("owner_email must be a valid email address".into());
        }

        let google_client_id = env_var("GOOGLE_CLIENT_ID")
            .or(toml_cfg.oauth.google_client_id)
            .ok_or("Missing Google OAuth client_id (set TETHERD_GOOGLE_CLIENT_ID or [oauth] in config.toml)")?;
        let google_client_secret = env_var("GOOGLE_CLIENT_SECRET")
            .or(toml_cfg.oauth.google_client_secret)
            .ok_or("Missing Google OAuth client_secret (set TETHERD_GOOGLE_CLIENT_SECRET or [oauth] in config.toml)")?;

        let root_raw = env_var("ROOT")
            .or(toml_cfg.root)
            .unwrap_or_else(|| "~".into());
        let root = fs::canonicalize(expand_tilde(&root_raw))
            .map_err(|e| format!("root directory '{root_raw}' is not accessible: {e}"))?;
        if !root.is_dir() {
            return Err("root must be an existing directory".into());
        }

        let staging_dir = env_var("STAGING_DIR")
            .or(toml_cfg.server.staging_dir)
            .map(|s| expand_tilde(&s))
            .unwrap_or_else(default_staging_dir);
        let state_dir = env_var("STATE_DIR")
            .or(toml_cfg.server.state_dir)
            .map(|s| expand_tilde(&s))
            .unwrap_or_else(default_state_dir);

        let host = env_var("HOST")
            .or(toml_cfg.server.host)
            .unwrap_or_else(|| "127.0.0.1".into());
        let port = match env_var("PORT") {
            Some(p) => p.parse::<u16>().map_err(|e| format!("Invalid PORT: {e}"))?,
            None => toml_cfg.server.port.unwrap_or(8765),
        };

        let allowed_redirect_patterns = match env_var("ALLOWED_REDIRECT_URIS") {
            Some(list) => list
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            None => match toml_cfg.security.allowed_redirect_uris {
                Some(list) if !list.is_empty() => list,
                _ => {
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
            },
        };

        let mut allowed_origins = vec![base_url.clone(), "https://gemini.google.com".into()];
        if let Some(extra_list) = toml_cfg.security.allowed_origins {
            for item in extra_list {
                let trimmed = item.trim();
                if !trimmed.is_empty() && !allowed_origins.iter().any(|o| o == trimmed) {
                    allowed_origins.push(trimmed.to_string());
                }
            }
        }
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
            .or(toml_cfg.server.max_conversions)
            .filter(|&n| n >= 1)
            .unwrap_or(2);

        let plugin_dirs = match env_var("PLUGIN_DIRS") {
            Some(raw) if raw.eq_ignore_ascii_case("none") => Vec::new(),
            Some(raw) => raw
                .split(':')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(expand_tilde)
                .collect(),
            None => match toml_cfg.plugins.dirs {
                Some(list) => list.into_iter().map(|s| expand_tilde(&s)).collect(),
                None => default_plugin_dirs(),
            },
        };

        let plugin_allow = match env_var("PLUGIN_ALLOW") {
            Some(raw) => raw
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            None => toml_cfg
                .plugins
                .allow
                .into_iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        };

        let plugin_deny = match env_var("PLUGIN_DENY") {
            Some(raw) => raw
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            None => toml_cfg
                .plugins
                .deny
                .into_iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        };

        let mut plugin_configs = BTreeMap::new();
        for (k, v) in toml_cfg.plugins.config {
            if let Ok(json_val) = serde_json::to_value(v) {
                plugin_configs.insert(k.to_lowercase(), json_val);
            }
        }

        let skill_dirs = match env_var("SKILL_DIRS") {
            Some(raw) if raw.eq_ignore_ascii_case("none") => Vec::new(),
            Some(raw) => raw
                .split(':')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(expand_tilde)
                .collect(),
            None => match toml_cfg.skills.dirs {
                Some(list) => list.into_iter().map(|s| expand_tilde(&s)).collect(),
                None => default_skill_dirs(),
            },
        };

        let skill_allow = match env_var("SKILL_ALLOW") {
            Some(raw) => raw
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            None => toml_cfg
                .skills
                .allow
                .into_iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        };

        let skill_deny = match env_var("SKILL_DENY") {
            Some(raw) => raw
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            None => toml_cfg
                .skills
                .deny
                .into_iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        };

        let mcp_config_paths = match env_var("MCP_CONFIG") {
            Some(raw) if raw.eq_ignore_ascii_case("none") => Vec::new(),
            Some(raw) => raw
                .split(':')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(expand_tilde)
                .collect(),
            None => match toml_cfg.mcp_proxy.config_paths {
                Some(list) => list.into_iter().map(|s| expand_tilde(&s)).collect(),
                None => default_mcp_config_paths(),
            },
        };

        let disable_mcp_proxy = env_bool_opt("DISABLE_MCP_PROXY")?
            .unwrap_or_else(|| !toml_cfg.mcp_proxy.enabled.unwrap_or(true));
        let trust_project_mcp = env_bool_opt("TRUST_PROJECT_MCP")?
            .or(toml_cfg.mcp_proxy.trust_project_mcp)
            .unwrap_or(false);
        let mcp_idle_timeout_secs = env_var("MCP_IDLE_TIMEOUT")
            .and_then(|v| v.parse::<u64>().ok())
            .or(toml_cfg.mcp_proxy.idle_timeout_secs)
            .filter(|&n| n >= 30)
            .unwrap_or(600);

        let default_perm_str = env_var("DEFAULT_PERM")
            .or(toml_cfg.permissions.default)
            .unwrap_or_else(|| "rwx".into());
        let default_perm = PermMode::parse(&default_perm_str)?;
        let enforce_landlock = env_bool_opt("ENFORCE_LANDLOCK")?
            .or(toml_cfg.permissions.enforce_landlock)
            .unwrap_or(false);
        let permissions = PermissionPolicy::build(
            &root,
            default_perm,
            enforce_landlock,
            &toml_cfg.permissions.paths,
        )?;

        Ok(Self {
            config_file,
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
            permissions,
            sandbox_root: env_bool_opt("SANDBOX_ROOT")?
                .or(toml_cfg.security.sandbox_root)
                .unwrap_or(false),
            disable_shell: env_bool_opt("DISABLE_SHELL")?
                .or(toml_cfg.security.disable_shell)
                .unwrap_or(false),
            read_only: env_bool_opt("READ_ONLY")?
                .or(toml_cfg.security.read_only)
                .unwrap_or(false),
            max_concurrent_conversions,
            plugin_dirs,
            plugin_allow,
            plugin_deny,
            plugin_configs,
            skill_dirs,
            skill_allow,
            skill_deny,
            mcp_config_paths,
            inline_mcp_servers: toml_cfg.mcp_servers,
            disable_mcp_proxy,
            trust_project_mcp,
            mcp_idle_timeout_secs,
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

    pub fn plugin_allowed(&self, name: &str) -> bool {
        let lower = name.to_lowercase();
        if self.plugin_deny.iter().any(|d| d == &lower) {
            return false;
        }
        if !self.plugin_allow.is_empty() {
            return self.plugin_allow.iter().any(|a| a == &lower);
        }
        true
    }

    pub fn plugin_config_json(&self, name: &str) -> serde_json::Value {
        self.plugin_configs
            .get(&name.to_lowercase())
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}))
    }

    pub fn skill_allowed(&self, name: &str) -> bool {
        let lower = name.to_lowercase();
        if self.skill_deny.iter().any(|d| d == &lower) {
            return false;
        }
        if !self.skill_allow.is_empty() {
            return self.skill_allow.iter().any(|a| a == &lower);
        }
        true
    }
}
