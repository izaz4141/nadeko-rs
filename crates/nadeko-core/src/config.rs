use anyhow::Result;
use config as config_crate;
use serde_json::{Map, Value};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::UNIX_EPOCH,
};

use crate::encryption::valid_encryption_format;
use crate::master_key::KeyBytes;

/// The app's settings schema, supplied once at startup.
#[derive(Debug, Clone, Copy)]
pub struct ConfigSchema {
    pub toml: &'static str,
}

/// Environment overrides allowed by the app.
#[derive(Debug, Clone, Copy)]
pub struct ConfigEnv {
    /// Prefix for app-specific variables such as `{prefix}_SERVER_PORT`.
    pub prefix: &'static str,
    /// `(environment variable, dotted config path)` pairs.
    pub mappings: &'static [(&'static str, &'static str)],
}

static SCHEMA: OnceLock<Schema> = OnceLock::new();
static DEFAULT_SETTINGS: OnceLock<Value> = OnceLock::new();
static ENV: OnceLock<ConfigEnv> = OnceLock::new();

/// Installs the app's schema and environment mappings.
///
/// Call once from the process entry point before any config access.
pub fn init(schema_config: ConfigSchema, env: ConfigEnv) -> Result<(), String> {
    if SCHEMA.get().is_some() {
        return Err("config::init called twice".to_string());
    }
    let parsed = Schema::from_toml(schema_config.toml)?;
    let defaults = build_defaults(&parsed);
    ENV.set(env)
        .map_err(|_| "config::init called twice".to_string())?;
    SCHEMA
        .set(parsed)
        .map_err(|_| "config::init called twice".to_string())?;
    DEFAULT_SETTINGS
        .set(defaults)
        .map_err(|_| "config::init called twice".to_string())?;
    Ok(())
}

fn schema() -> &'static Schema {
    SCHEMA
        .get()
        .expect("config::init must run before config access")
}

fn defaults() -> &'static Value {
    DEFAULT_SETTINGS
        .get()
        .expect("config::init must run before config access")
}

fn env_config() -> &'static ConfigEnv {
    ENV.get()
        .expect("config::init must run before config access")
}

fn build_defaults(schema: &Schema) -> Value {
    let mut root = Value::Object(Map::new());
    set_path(&mut root, "schema_version", Value::from(schema.version));
    for (path, spec) in &schema.entries {
        if is_item_path(path) {
            continue;
        }
        set_path(&mut root, path, spec.default.clone());
    }
    root
}

/// Version reported for a config document that carries no `schema_version`.
pub fn current_schema_version() -> u64 {
    schema().version
}

#[derive(Debug, Clone)]
pub struct SettingSpec {
    pub kind: String,
    pub values: Vec<String>,
    pub default: Value,
    pub scope: String,
    pub admin: bool,
    pub secret: bool,
    pub web_local: bool,
    pub min: Option<f64>,
    pub max: Option<f64>,
}

impl SettingSpec {
    pub fn is_device(&self) -> bool {
        self.scope == "device"
    }

    pub fn is_global(&self) -> bool {
        self.scope == "global"
    }
}

#[derive(Debug, Clone)]
pub struct UserSettingSpec {
    pub kind: String,
    pub values: Vec<String>,
    pub default: Value,
    pub secret: bool,
    pub min: Option<f64>,
    pub max: Option<f64>,
}

#[derive(Debug)]
pub struct Schema {
    pub version: u64,
    pub entries: Vec<(String, SettingSpec)>,
    pub user_entries: Vec<(String, UserSettingSpec)>,
}

impl Schema {
    pub fn spec(&self, path: &str) -> Option<&SettingSpec> {
        self.entries.iter().find(|(p, _)| p == path).map(|(_, s)| s)
    }

    pub fn user_spec(&self, key: &str) -> Option<&UserSettingSpec> {
        self.user_entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, s)| s)
    }

    fn any(&self, path: &str, predicate: impl Fn(&SettingSpec) -> bool) -> bool {
        self.entries
            .iter()
            .any(|(p, s)| matches_prefix(path, p) && predicate(s))
    }
}

impl Schema {
    /// Parses a settings manifest supplied by the app.
    pub fn from_toml(toml_text: &str) -> Result<Self, String> {
        let raw: RawSchema = toml::from_str(toml_text).map_err(|e| e.to_string())?;

        let mut raw_entries = Vec::new();
        flatten_schema(&raw.settings, "", &mut raw_entries);
        let entries = raw_entries
            .into_iter()
            .map(|(path, spec)| {
                (
                    path,
                    SettingSpec {
                        kind: spec.kind,
                        values: spec.values,
                        default: spec.default,
                        scope: spec.scope,
                        admin: spec.admin,
                        secret: spec.secret,
                        web_local: spec.web_local,
                        min: spec.min,
                        max: spec.max,
                    },
                )
            })
            .collect();

        let mut raw_user_entries = Vec::new();
        flatten_schema(&raw.user_settings, "", &mut raw_user_entries);
        let user_entries = raw_user_entries
            .into_iter()
            .map(|(key, spec)| {
                (
                    key,
                    UserSettingSpec {
                        kind: spec.kind,
                        values: spec.values,
                        default: spec.default,
                        secret: spec.secret,
                        min: spec.min,
                        max: spec.max,
                    },
                )
            })
            .collect();

        Ok(Schema {
            version: raw.version,
            entries,
            user_entries,
        })
    }
}

/// Returns true when `path` is `prefix` itself or sits underneath it.
fn matches_prefix(path: &str, prefix: &str) -> bool {
    if path == prefix {
        return true;
    }
    path.len() > prefix.len() && path.starts_with(prefix) && path.as_bytes()[prefix.len()] == b'.'
}

fn is_item_path(path: &str) -> bool {
    path.contains("[]")
}

#[derive(serde::Deserialize)]
struct RawSchema {
    version: u64,
    #[serde(default)]
    settings: toml::Table,
    #[serde(default)]
    user_settings: toml::Table,
}

#[derive(serde::Deserialize)]
struct RawSpec {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    values: Vec<String>,
    #[serde(default)]
    default: Value,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    secret: bool,
    #[serde(default)]
    web_local: bool,
    #[serde(default)]
    min: Option<f64>,
    #[serde(default)]
    max: Option<f64>,
}

const SPEC_KEYS: &[&str] = &[
    "type",
    "values",
    "default",
    "scope",
    "admin",
    "secret",
    "web_local",
    "min",
    "max",
    "item",
];

fn flatten_schema(table: &toml::Table, prefix: &str, out: &mut Vec<(String, RawSpec)>) {
    for (key, value) in table {
        let Some(node) = value.as_table() else {
            continue;
        };
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        flatten_node(node, &path, out);
    }
}

fn flatten_node(node: &toml::Table, path: &str, out: &mut Vec<(String, RawSpec)>) {
    if node.contains_key("type") {
        let spec: RawSpec = toml::Value::Table(node.clone())
            .try_into()
            .unwrap_or_else(|e| panic!("invalid settings schema entry `{path}`: {e}"));
        let is_array = spec.kind == "array";
        out.push((path.to_string(), spec));
        for (key, value) in node {
            if SPEC_KEYS.contains(&key.as_str()) {
                continue;
            }
            let Some(child) = value.as_table() else {
                continue;
            };
            let child_path = if is_array && key == "items" {
                format!("{path}[]")
            } else {
                format!("{path}.{key}")
            };
            flatten_node(child, &child_path, out);
        }
    } else {
        for (key, value) in node {
            let Some(child) = value.as_table() else {
                continue;
            };
            flatten_node(child, &format!("{path}.{key}"), out);
        }
    }
}

/// Returns true when the per-user setting `key` holds a secret value.
///
/// Per-user settings are flat key/value rows in the database, not part of the
/// config document; the schema only marks which keys must be encrypted.
pub fn is_secret_user_setting(key: &str) -> bool {
    schema().user_spec(key).map(|s| s.secret).unwrap_or(false)
}

/// Prepares a per-user setting value for storage.
///
/// Secret values are encrypted with the master key; every other value is
/// stored as-is. An already encrypted value is left untouched, so writing the
/// same value twice does not encrypt it twice. When the master key cannot be
/// used the plaintext is stored, so the setting stays readable.
pub fn encode_user_setting(key_name: &str, value: &str, key: &KeyBytes) -> String {
    if !is_secret_user_setting(key_name) || value.is_empty() {
        return value.to_string();
    }
    if valid_encryption_format(value) {
        return value.to_string();
    }
    key.encrypt(value).unwrap_or_else(|_| value.to_string())
}

/// Restores a per-user setting value read from storage.
///
/// Secret values are decrypted with the master key. Values stored before
/// encryption was introduced are still plaintext and pass through unchanged,
/// as do values that cannot be decrypted.
pub fn decode_user_setting(key_name: &str, value: &str, key: &KeyBytes) -> String {
    if !is_secret_user_setting(key_name) {
        return value.to_string();
    }
    if !valid_encryption_format(value) {
        return value.to_string();
    }
    key.decrypt(value).unwrap_or_else(|_| value.to_string())
}

/// A fresh copy of the default document.
pub fn default_settings() -> Value {
    defaults().clone()
}

pub fn path_is_device(path: &str) -> bool {
    schema().any(path, |s| s.is_device())
}

pub fn path_is_secret(path: &str) -> bool {
    schema().any(path, |s| s.secret)
}

pub fn path_is_admin(path: &str) -> bool {
    schema().any(path, |s| s.admin)
}

pub fn path_is_web_local(path: &str) -> bool {
    schema().any(path, |s| s.web_local)
}

/// Reads a dotted path out of a JSON document.
pub fn get_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = root;
    for part in path.split('.') {
        current = current.get(part)?;
    }
    Some(current)
}

/// Mutable counterpart to [`get_path`].
pub fn get_path_mut<'a>(root: &'a mut Value, path: &str) -> Option<&'a mut Value> {
    let mut current = root;
    for part in path.split('.') {
        current = current.get_mut(part)?;
    }
    Some(current)
}

/// Removes a dotted path from a JSON document.
pub fn remove_path(root: &mut Value, path: &str) {
    let Some((parent, leaf)) = path.rsplit_once('.') else {
        if let Value::Object(map) = root {
            map.remove(path);
        }
        return;
    };
    if let Some(Value::Object(map)) = get_path_mut(root, parent) {
        map.remove(leaf);
    }
}

/// Writes a dotted path into a JSON document, creating intermediate objects.
pub fn set_path(root: &mut Value, path: &str, value: Value) {
    let mut parts = path.split('.').peekable();
    let mut current = root;
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            if !current.is_object() {
                *current = Value::Object(Map::new());
            }
            if let Value::Object(map) = current {
                map.insert(part.to_string(), value);
            }
            return;
        }
        if !current.is_object() {
            *current = Value::Object(Map::new());
        }
        let map = current.as_object_mut().expect("object");
        current = map
            .entry(part.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
    }
}

/// Returns a deep copy of `value` with every path matching `should_strip` removed.
pub fn strip_paths(value: &Value, should_strip: impl Fn(&str) -> bool) -> Value {
    fn walk(value: &Value, prefix: &str, should_strip: &impl Fn(&str) -> bool) -> Value {
        match value {
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (key, child) in map {
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    if should_strip(&path) {
                        continue;
                    }
                    out.insert(key.clone(), walk(child, &path, should_strip));
                }
                Value::Object(out)
            }
            Value::Array(items) => {
                let item_prefix = format!("{prefix}[]");
                Value::Array(
                    items
                        .iter()
                        .map(|i| walk(i, &item_prefix, should_strip))
                        .collect(),
                )
            }
            other => other.clone(),
        }
    }
    walk(value, "", &should_strip)
}

/// Removes objects that ended up empty, e.g. a parent whose every child was
/// stripped from a response.
pub fn prune_empty(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, child) in map {
                let child = prune_empty(child);
                if child.as_object().map(|m| m.is_empty()).unwrap_or(false) {
                    continue;
                }
                out.insert(key, child);
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// Merges `incoming` into `current`.
///
/// Objects merge recursively, arrays replace wholesale (saved accounts keep a
/// stored API key when the incoming account omits or blanks it), and `null`
/// resets the path to `default`. Unknown keys in `current` are preserved.
pub fn merge_into(current: &Value, incoming: &Value, default: &Value) -> Value {
    merge_at(current, incoming, default, "")
}

fn merge_at(current: &Value, incoming: &Value, default: &Value, path: &str) -> Value {
    match (current, incoming) {
        (Value::Object(a), Value::Object(b)) => {
            let mut out = a.clone();
            for (key, value) in b {
                let fallback = default.get(key).unwrap_or(&Value::Null);
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let next = match out.get(key) {
                    Some(existing) => merge_at(existing, value, fallback, &child_path),
                    None => {
                        if value.is_null() {
                            fallback.clone()
                        } else {
                            value.clone()
                        }
                    }
                };
                out.insert(key.clone(), next);
            }
            Value::Object(out)
        }
        (Value::Array(existing), Value::Array(incoming)) if path == "accounts.saved" => {
            Value::Array(merge_saved_accounts(existing, incoming))
        }
        (_, Value::Array(b)) => Value::Array(b.clone()),
        (_, Value::Null) => default.clone(),
        (_, other) => other.clone(),
    }
}

/// Merges saved accounts by identity, keeping a stored nonempty `api_key` when
/// the incoming account omits or blanks it. Accounts missing from `incoming`
/// are deleted; an explicit nonempty incoming key replaces the stored one.
fn merge_saved_accounts(current: &[Value], incoming: &[Value]) -> Vec<Value> {
    incoming
        .iter()
        .map(|account| {
            let Some(prior) = retained_account(current, account) else {
                return account.clone();
            };
            let incoming_key = account.get("api_key").and_then(Value::as_str).unwrap_or("");
            if !incoming_key.trim().is_empty() {
                return account.clone();
            }
            let prior_key = prior.get("api_key").and_then(Value::as_str).unwrap_or("");
            if prior_key.is_empty() {
                return account.clone();
            }
            let mut account = account.clone();
            if let Some(map) = account.as_object_mut() {
                map.insert("api_key".to_string(), Value::String(prior_key.to_string()));
            }
            account
        })
        .collect()
}

/// Finds the single stored account that `account` refers to, or `None` when the
/// identity is missing or ambiguous.
fn retained_account<'a>(current: &'a [Value], account: &Value) -> Option<&'a Value> {
    if let Some(id) = account
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
    {
        return unique_match(current, |prior| {
            prior.get("id").and_then(Value::as_str) == Some(id)
        });
    }

    let host = account.get("host").and_then(Value::as_str);
    let port = account.get("port");
    let username = account.get("username").and_then(Value::as_str);
    unique_match(current, |prior| {
        prior
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .is_none()
            && prior.get("host").and_then(Value::as_str) == host
            && prior.get("port") == port
            && prior.get("username").and_then(Value::as_str) == username
    })
}

fn unique_match(current: &[Value], predicate: impl Fn(&Value) -> bool) -> Option<&Value> {
    let mut matches = current.iter().filter(|prior| predicate(prior));
    let first = matches.next()?;
    if matches.next().is_some() {
        None
    } else {
        Some(first)
    }
}

/// Returns true when `value` is usable for `spec`.
pub fn value_matches_spec(spec: &SettingSpec, value: &Value) -> bool {
    let in_range = |n: f64| {
        spec.min.map(|m| n >= m).unwrap_or(true) && spec.max.map(|m| n <= m).unwrap_or(true)
    };
    match spec.kind.as_str() {
        "string" => value.is_string(),
        "bool" => value.is_boolean(),
        "int" => match value.as_i64() {
            Some(n) => in_range(n as f64),
            None => false,
        },
        "number" => match value.as_f64() {
            Some(n) => in_range(n),
            None => false,
        },
        "enum" => value
            .as_str()
            .map(|s| spec.values.iter().any(|v| v == s))
            .unwrap_or(false),
        "color" => value
            .as_str()
            .map(|s| {
                s.len() == 7 && s.starts_with('#') && s[1..].chars().all(|c| c.is_ascii_hexdigit())
            })
            .unwrap_or(false),
        "array" => value.is_array(),
        _ => false,
    }
}

/// Fills every declared path with its default and replaces unusable values.
///
/// Unknown keys are left untouched, and the document's `schema_version` is
/// stamped with the version this build knows.
pub fn apply_schema_defaults(value: &mut Value) {
    for (path, spec) in &schema().entries {
        if is_item_path(path) {
            continue;
        }
        let usable = get_path(value, path)
            .map(|v| value_matches_spec(spec, v))
            .unwrap_or(false);
        if !usable {
            set_path(value, path, spec.default.clone());
        }
    }
    set_path(value, "schema_version", Value::from(schema().version));
}

/// Raised when a config document was written by a different schema version, or
/// declares a version that is not an unsigned integer.
#[derive(Debug)]
pub struct SchemaVersionMismatch {
    pub found: Value,
    pub expected: u64,
}

impl std::fmt::Display for SchemaVersionMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "config schema version {} does not match this build's {}",
            self.found, self.expected
        )
    }
}

impl std::error::Error for SchemaVersionMismatch {}

/// Returns true if `error` means the document belongs to another schema version.
pub fn is_version_mismatch(error: &anyhow::Error) -> bool {
    error.downcast_ref::<SchemaVersionMismatch>().is_some()
}

/// Raised when the config file exists but is not valid TOML.
#[derive(Debug)]
pub struct ConfigParseError {
    pub path: PathBuf,
    pub reason: String,
}

impl std::fmt::Display for ConfigParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cannot parse config file {}: {}",
            self.path.display(),
            self.reason
        )
    }
}

impl std::error::Error for ConfigParseError {}

/// Returns true when a config file exists but cannot be used, so the caller must
/// fall back to read-only defaults instead of overwriting it.
pub fn is_unusable_config(error: &anyhow::Error) -> bool {
    is_version_mismatch(error) || error.downcast_ref::<ConfigParseError>().is_some()
}

/// The allowlisted environment overrides, mapped onto config paths.
fn environment_layer() -> Value {
    environment_layer_from(|name| std::env::var(name).ok())
}

fn parse_server_port(value: &str) -> Option<u64> {
    value
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|port| (1..=65535).contains(port))
}

fn server_port_variable() -> String {
    env_config()
        .mappings
        .iter()
        .find(|(_, path)| *path == "server.port")
        .map(|(variable, _)| (*variable).to_string())
        .unwrap_or_else(|| format!("{}_SERVER_PORT", env_config().prefix))
}

/// Returns the server port forced by the app's port variable, when it is a
/// valid port in the schema's range.
pub fn environment_server_port() -> Option<u64> {
    std::env::var(server_port_variable())
        .ok()
        .and_then(|value| parse_server_port(&value))
}

fn environment_layer_from(get: impl Fn(&str) -> Option<String>) -> Value {
    let mut root = Value::Object(Map::new());

    for &(variable, path) in env_config().mappings {
        let Some(value) = get(variable) else {
            continue;
        };
        if path == "server.port" {
            if let Some(port) = parse_server_port(&value) {
                set_path(&mut root, path, Value::from(port));
            }
            continue;
        }
        let value = value.trim();
        if !value.is_empty() {
            set_path(&mut root, path, Value::String(value.to_string()));
        }
    }

    root
}

/// Merges schema defaults, the file document and the environment layer, with
/// later sources winning. Objects merge, arrays replace and key case is kept.
fn layer_config(file: &Value, env: &Value) -> Result<Value> {
    let merged = config_crate::Config::builder()
        .add_source(config_crate::Config::try_from(defaults())?)
        .add_source(config_crate::Config::try_from(file)?)
        .add_source(config_crate::Config::try_from(env)?)
        .build()?;
    Ok(merged.try_deserialize::<Value>()?)
}

/// Recursively removes `null` values, which TOML cannot represent.
pub(crate) fn drop_nulls(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, value)| !value.is_null())
                .map(|(key, value)| (key, drop_nulls(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .filter(|value| !value.is_null())
                .map(drop_nulls)
                .collect(),
        ),
        other => other,
    }
}

/// Walks every value whose schema path is marked `secret`.
///
/// Array items extend the schema path with `[]`, so `accounts.saved[].api_key`
/// is matched at `accounts.saved.<item>.api_key` in the document.
fn visit_secret_values(value: &mut Value, schema_path: &str, visit: &mut impl FnMut(&mut Value)) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                let path = if schema_path.is_empty() {
                    key.clone()
                } else {
                    format!("{schema_path}.{key}")
                };
                if schema()
                    .spec(&path)
                    .map(|spec| spec.secret)
                    .unwrap_or(false)
                {
                    visit(child);
                } else {
                    visit_secret_values(child, &path, visit);
                }
            }
        }
        Value::Array(items) => {
            let item_path = format!("{schema_path}[]");
            for item in items.iter_mut() {
                visit_secret_values(item, &item_path, visit);
            }
        }
        _ => {}
    }
}

/// Replaces every encrypted secret with its plaintext, leaving plaintext and
/// unreadable values untouched.
pub fn decrypt_secret_values(value: &mut Value, key: &KeyBytes) {
    visit_secret_values(value, "", &mut |slot| {
        let Some(stored) = slot.as_str() else {
            return;
        };
        if let Ok(plain) = key.decrypt(normalize_secret(stored)) {
            *slot = Value::String(plain);
        }
    });
}

/// Encrypts every plaintext secret, skipping empty and already-encrypted ones.
pub fn encrypt_secret_values(value: &mut Value, key: &KeyBytes) {
    visit_secret_values(value, "", &mut |slot| {
        let Some(stored) = slot.as_str() else {
            return;
        };
        let plain = normalize_secret(stored);
        if plain.is_empty() || valid_encryption_format(plain) {
            return;
        }
        if let Ok(encrypted) = key.encrypt(plain) {
            *slot = Value::String(encrypted);
        }
    });
}

/// Encrypts every schema-declared secret, drops nulls, and serializes TOML.
pub fn config_to_toml(settings: &Value, key: &KeyBytes) -> Result<String> {
    let mut out = settings.clone();
    encrypt_secret_values(&mut out, key);
    Ok(toml::to_string_pretty(&drop_nulls(out))?)
}

pub fn validate_schema_version(value: &Value) -> Result<(), SchemaVersionMismatch> {
    match value.get("schema_version") {
        None => Ok(()),
        Some(declared) if declared.as_u64() == Some(schema().version) => Ok(()),
        Some(declared) => Err(SchemaVersionMismatch {
            found: declared.clone(),
            expected: schema().version,
        }),
    }
}

pub async fn load_config(path: String, key: Option<&KeyBytes>) -> Result<Arc<AppConfig>> {
    let config_path = PathBuf::from(path.clone());
    if !config_path.exists() || !config_path.is_file() {
        anyhow::bail!("Config file is not valid: {}", path);
    }

    let contents = tokio::fs::read_to_string(&config_path).await?;
    let file_value: Value = toml::from_str(&contents).map_err(|e| ConfigParseError {
        path: config_path.clone(),
        reason: e.message().to_string(),
    })?;

    validate_schema_version(&file_value).map_err(anyhow::Error::new)?;

    let mut config_val = layer_config(&file_value, &environment_layer())?;

    if let Some(key) = key {
        decrypt_secret_values(&mut config_val, key);
    }

    apply_schema_defaults(&mut config_val);

    let config_metadata = tokio::fs::metadata(&config_path).await?;
    let config_modified = config_metadata.modified()?;
    let config_mtime = config_modified.duration_since(UNIX_EPOCH)?.as_nanos();
    Ok(Arc::new(AppConfig {
        value: config_val,
        path: config_path,
        mtime: config_mtime,
        writable: true,
    }))
}

pub async fn load_default_config(path: String) -> Result<Arc<AppConfig>> {
    let config_path = PathBuf::from(&path);
    let config = drop_nulls(default_settings());
    let effective = layer_config(&config, &environment_layer())?;

    if let Some(parent) = config_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let toml_str = toml::to_string_pretty(&config)?;
    tokio::fs::write(&config_path, toml_str).await?;

    let config_metadata = tokio::fs::metadata(&config_path).await?;
    let config_modified = config_metadata.modified()?;
    let config_mtime = config_modified.duration_since(UNIX_EPOCH)?.as_nanos();
    Ok(Arc::new(AppConfig {
        value: effective,
        path: config_path,
        mtime: config_mtime,
        writable: true,
    }))
}

/// Returns `path`'s modification time in nanoseconds since the Unix epoch, or
/// `None` when the file is missing or its mtime cannot be read.
pub async fn config_file_mtime(path: &Path) -> Option<u128> {
    let modified = tokio::fs::metadata(path).await.ok()?.modified().ok()?;
    Some(modified.duration_since(UNIX_EPOCH).ok()?.as_nanos())
}

/// An in-memory default document that must never be written back over the file
/// it was derived from. `mtime` records the rejected file's modification time
/// so reloads are skipped until that file changes.
pub fn readonly_default_config(path: String, mtime: u128) -> Arc<AppConfig> {
    Arc::new(AppConfig {
        value: default_settings(),
        path: PathBuf::from(path),
        mtime,
        writable: false,
    })
}

pub fn normalize_secret(s: &str) -> &str {
    let s = s.trim();

    if s.len() >= 2 {
        let b = s.as_bytes();
        if (b[0] == b'"' && b[s.len() - 1] == b'"') || (b[0] == b'\'' && b[s.len() - 1] == b'\'') {
            return &s[1..s.len() - 1];
        }
    }

    s
}

/// Returns true if `host` refers to the local machine.
pub fn is_local_host(host: &str) -> bool {
    let h = host.trim();
    h.eq_ignore_ascii_case("127.0.0.1") || h.eq_ignore_ascii_case("localhost")
}

pub struct AppConfig {
    pub value: Value,
    pub path: PathBuf,
    pub mtime: u128,
    /// False when the document could not be read and an in-memory default is
    /// standing in for it. Such a config must never be persisted.
    pub writable: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SCHEMA: &str = r#"
version = 1

[settings.accounts.saved]
type = "array"
item = "account"
default = []
scope = "device"

[settings.accounts.saved.items.api_key]
type = "string"
default = ""
scope = "device"
secret = true

[settings.accounts.saved.items.display_name]
type = "string"
default = ""
scope = "device"

[settings.accounts.saved.items.host]
type = "string"
default = "127.0.0.1"
scope = "device"

[settings.accounts.saved.items.id]
type = "string"
default = ""
scope = "device"

[settings.accounts.saved.items.label]
type = "string"
default = ""
scope = "device"

[settings.accounts.saved.items.port]
type = "int"
default = 8181
scope = "device"

[settings.accounts.saved.items.role]
type = "string"
default = "user"
scope = "device"

[settings.accounts.saved.items.username]
type = "string"
default = ""
scope = "device"

[settings.downloads.quality]
type = "enum"
values = ["best", "lossless", "high", "medium", "low"]
default = "best"
scope = "global"

[settings.downloads.source]
type = "enum"
values = ["primary", "secondary"]
default = "primary"
scope = "global"

[settings.interface.theme.mode]
type = "enum"
values = ["light", "dark", "system"]
default = "system"
scope = "device"

[settings.library.organization.naming_pattern]
type = "string"
default = "{album_artist}/{album}/{track_num} {title}"
scope = "global"

[settings.integrations.primary.url]
type = "string"
default = ""
scope = "global"

[settings.integrations.primary.api_key]
type = "string"
default = ""
scope = "global"
secret = true

[settings.integrations.secondary.url]
type = "string"
default = ""
scope = "global"

[settings.integrations.secondary.api_key]
type = "string"
default = ""
scope = "global"
secret = true

[settings.server.host]
type = "string"
default = "127.0.0.1"
scope = "global"

[settings.server.port]
type = "int"
default = 8181
scope = "global"
min = 1
max = 65535

[user_settings.listenbrainz_token]
type = "string"
default = ""
secret = true

[user_settings.lyrics_prefersync]
type = "bool"
default = false
"#;

    const TEST_ENV: ConfigEnv = ConfigEnv {
        prefix: "TEST",
        mappings: &[
            ("TEST_SERVER_PORT", "server.port"),
            ("TEST_PRIMARY_URL", "integrations.primary.url"),
            ("TEST_PRIMARY_API_KEY", "integrations.primary.api_key"),
            ("TEST_SECONDARY_URL", "integrations.secondary.url"),
            ("TEST_SECONDARY_API_KEY", "integrations.secondary.api_key"),
        ],
    };

    fn init_test() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            init(ConfigSchema { toml: TEST_SCHEMA }, TEST_ENV).expect("test config init");
        });
    }

    #[test]
    fn schema_is_self_consistent() {
        init_test();
        let mut seen = std::collections::HashSet::new();
        for (path, spec) in &schema().entries {
            assert!(seen.insert(path.clone()), "duplicate path `{path}`");
            assert!(
                spec.scope == "device" || spec.scope == "global",
                "`{path}` has an unknown scope `{}`",
                spec.scope
            );
            if is_item_path(path) {
                continue;
            }
            assert!(
                value_matches_spec(spec, &spec.default),
                "`{path}` default {:?} does not match its type `{}`",
                spec.default,
                spec.kind
            );
            if spec.kind == "enum" {
                assert!(!spec.values.is_empty(), "`{path}` enum has no values");
                assert!(
                    spec.default
                        .as_str()
                        .map(|d| spec.values.iter().any(|v| v == d))
                        .unwrap_or(false),
                    "`{path}` default is not one of its values"
                );
            }
        }
    }

    #[test]
    fn user_settings_are_flat_and_declared() {
        init_test();
        let mut seen = std::collections::HashSet::new();
        for (key, spec) in &schema().user_entries {
            assert!(seen.insert(key.clone()), "duplicate user setting `{key}`");
            assert!(
                !key.contains('.') && !key.contains("[]"),
                "user setting `{key}` must be a flat database key"
            );
            assert!(
                value_matches_spec(
                    &SettingSpec {
                        kind: spec.kind.clone(),
                        values: spec.values.clone(),
                        default: spec.default.clone(),
                        scope: String::new(),
                        admin: false,
                        secret: spec.secret,
                        web_local: false,
                        min: spec.min,
                        max: spec.max,
                    },
                    &spec.default
                ),
                "`{key}` default {:?} does not match its type `{}`",
                spec.default,
                spec.kind
            );
        }
        assert_eq!(
            schema().user_spec("listenbrainz_token").map(|s| s.secret),
            Some(true)
        );
        assert_eq!(
            schema().user_spec("lyrics_prefersync").map(|s| s.secret),
            Some(false)
        );
        assert!(is_secret_user_setting("listenbrainz_token"));
        assert!(!is_secret_user_setting("lyrics_prefersync"));
    }

    #[test]
    fn user_setting_secrets_are_encrypted_from_the_schema() {
        init_test();
        let key = test_key();
        let stored = encode_user_setting("listenbrainz_token", "token", &key);
        assert!(stored.starts_with("NDK:"));
        assert_eq!(
            decode_user_setting("listenbrainz_token", &stored, &key),
            "token"
        );
        assert_eq!(
            encode_user_setting("lyrics_prefersync", "true", &key),
            "true"
        );
    }

    #[test]
    fn schema_tree_flattens_to_dotted_paths_in_manifest_order() {
        init_test();
        assert!(schema().spec("accounts.saved[].api_key").is_some());
        assert!(schema().spec("accounts.saved[].username").is_some());
        assert!(schema().spec("accounts.saved.items.api_key").is_none());
        assert!(schema().spec("server.port").is_some());

        let table: toml::Table = toml::from_str(
            r#"
[z]
type = "bool"
default = false

[a]
type = "bool"
default = false
"#,
        )
        .expect("table");
        let mut out = Vec::new();
        flatten_schema(&table, "", &mut out);
        assert_eq!(
            out.iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            vec!["z", "a"]
        );
    }

    #[test]
    fn defaults_fold_to_a_nested_document() {
        init_test();
        let defaults = default_settings();
        assert_eq!(
            defaults.get("schema_version").and_then(|v| v.as_u64()),
            Some(schema().version)
        );
        assert_eq!(
            get_path(&defaults, "library.organization.naming_pattern").and_then(|v| v.as_str()),
            schema()
                .spec("library.organization.naming_pattern")
                .map(|s| s.default.as_str().unwrap_or(""))
        );
        assert!(
            get_path(&defaults, "accounts.saved")
                .map(|v| v.is_array())
                .unwrap_or(false)
        );
        for (path, spec) in &schema().entries {
            if is_item_path(path) {
                continue;
            }
            assert_eq!(
                get_path(&defaults, path),
                Some(&spec.default),
                "`{path}` missing from the folded defaults"
            );
        }
    }

    #[test]
    fn stripping_is_path_aware() {
        init_test();
        let mut value = default_settings();
        set_path(
            &mut value,
            "accounts.saved",
            serde_json::json!([{
                "id": "user-1",
                "host": "127.0.0.1",
                "port": 8181,
                "username": "alice",
                "display_name": "Alice",
                "label": "alice@localhost",
                "role": "admin",
                "api_key": "account-secret"
            }]),
        );
        let stripped = strip_paths(&value, path_is_device);
        assert!(get_path(&stripped, "accounts.saved").is_none());
        assert!(get_path(&stripped, "library.organization.naming_pattern").is_some());
        assert!(get_path(&stripped, "integrations.primary.url").is_some());

        let no_secrets = strip_paths(&value, path_is_secret);
        assert!(get_path(&no_secrets, "integrations.primary.api_key").is_none());
        assert!(get_path(&no_secrets, "integrations.primary.url").is_some());

        let account = &no_secrets["accounts"]["saved"][0];
        assert!(account.get("api_key").is_none());
        assert_eq!(account["username"], "alice");
        assert_eq!(account["host"], "127.0.0.1");
        assert_eq!(account["port"], 8181);
        assert_eq!(account["display_name"], "Alice");
    }

    #[test]
    fn merging_resets_nulls_and_replaces_arrays() {
        init_test();
        let defaults = default_settings();
        let current = default_settings();
        let incoming = serde_json::json!({
            "downloads": { "quality": "lossless" },
            "accounts": { "saved": [] },
            "interface": { "theme": { "mode": null } }
        });
        let merged = merge_into(&current, &incoming, &defaults);
        assert_eq!(
            get_path(&merged, "downloads.quality").and_then(|v| v.as_str()),
            Some("lossless")
        );
        assert_eq!(
            get_path(&merged, "downloads.source").and_then(|v| v.as_str()),
            Some("primary")
        );
        assert_eq!(
            get_path(&merged, "interface.theme.mode").and_then(|v| v.as_str()),
            Some("system")
        );
        assert_eq!(
            get_path(&merged, "accounts.saved")
                .and_then(|v| v.as_array())
                .map(|accounts| accounts.len()),
            Some(0)
        );
    }

    #[test]
    fn merging_saved_accounts_preserves_api_keys() {
        init_test();
        let defaults = default_settings();
        let mut current = default_settings();
        set_path(
            &mut current,
            "accounts.saved",
            serde_json::json!([
                {
                    "id": "u1",
                    "host": "127.0.0.1",
                    "port": 8181,
                    "username": "alice",
                    "display_name": "Alice",
                    "label": "alice@localhost",
                    "role": "admin",
                    "api_key": "alice-secret"
                },
                {
                    "id": "u2",
                    "host": "127.0.0.1",
                    "port": 8181,
                    "username": "bob",
                    "display_name": "Bob",
                    "label": "bob@localhost",
                    "role": "user",
                    "api_key": "bob-secret"
                }
            ]),
        );

        let incoming = serde_json::json!({
            "accounts": {
                "saved": [
                    {
                        "id": "u1",
                        "host": "127.0.0.1",
                        "port": 8181,
                        "username": "alice",
                        "display_name": "Alice Updated",
                        "label": "alice@localhost",
                        "role": "admin"
                    },
                    {
                        "id": "u2",
                        "host": "127.0.0.1",
                        "port": 8181,
                        "username": "bob",
                        "display_name": "Bob",
                        "label": "bob@localhost",
                        "role": "user",
                        "api_key": ""
                    },
                    {
                        "id": "u3",
                        "host": "10.0.0.5",
                        "port": 8181,
                        "username": "carol",
                        "display_name": "Carol",
                        "label": "carol@remote",
                        "role": "user",
                        "api_key": ""
                    }
                ]
            }
        });

        let merged = merge_into(&current, &incoming, &defaults);
        let accounts = get_path(&merged, "accounts.saved")
            .and_then(|v| v.as_array())
            .expect("accounts");
        assert_eq!(accounts.len(), 3);
        assert_eq!(accounts[0]["api_key"], "alice-secret");
        assert_eq!(accounts[0]["display_name"], "Alice Updated");
        assert_eq!(accounts[1]["api_key"], "bob-secret");
        assert_eq!(accounts[2]["api_key"], "");
    }

    #[test]
    fn merging_saved_accounts_replaces_explicit_keys_and_deletes_missing_accounts() {
        init_test();
        let defaults = default_settings();
        let mut current = default_settings();
        set_path(
            &mut current,
            "accounts.saved",
            serde_json::json!([
                {
                    "id": "u1",
                    "host": "127.0.0.1",
                    "port": 8181,
                    "api_key": "old"
                },
                {
                    "id": "u2",
                    "host": "127.0.0.1",
                    "port": 8181,
                    "api_key": "removed"
                }
            ]),
        );
        let incoming = serde_json::json!({
            "accounts": {
                "saved": [
                    {
                        "id": "u1",
                        "host": "127.0.0.1",
                        "port": 8181,
                        "api_key": "new"
                    }
                ]
            }
        });

        let merged = merge_into(&current, &incoming, &defaults);
        let accounts = get_path(&merged, "accounts.saved")
            .and_then(|v| v.as_array())
            .expect("accounts");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0]["id"], "u1");
        assert_eq!(accounts[0]["api_key"], "new");
    }

    #[test]
    fn merging_saved_accounts_separates_empty_ids_by_username() {
        init_test();
        let defaults = default_settings();
        let mut current = default_settings();
        set_path(
            &mut current,
            "accounts.saved",
            serde_json::json!([
                {
                    "id": "",
                    "host": "10.0.0.5",
                    "port": 8181,
                    "username": "alice",
                    "api_key": "alice-secret"
                },
                {
                    "id": "",
                    "host": "10.0.0.5",
                    "port": 8181,
                    "username": "bob",
                    "api_key": "bob-secret"
                }
            ]),
        );
        let incoming = serde_json::json!({
            "accounts": {
                "saved": [
                    {
                        "id": "",
                        "host": "10.0.0.5",
                        "port": 8181,
                        "username": "bob",
                        "api_key": ""
                    }
                ]
            }
        });

        let merged = merge_into(&current, &incoming, &defaults);
        let accounts = get_path(&merged, "accounts.saved")
            .and_then(|v| v.as_array())
            .expect("accounts");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0]["username"], "bob");
        assert_eq!(accounts[0]["api_key"], "bob-secret");
    }

    #[test]
    fn merging_saved_accounts_rejects_ambiguous_empty_id_matches() {
        init_test();
        let defaults = default_settings();
        let mut current = default_settings();
        set_path(
            &mut current,
            "accounts.saved",
            serde_json::json!([
                {
                    "id": "",
                    "host": "10.0.0.5",
                    "port": 8181,
                    "username": "alice",
                    "api_key": "first"
                },
                {
                    "id": "",
                    "host": "10.0.0.5",
                    "port": 8181,
                    "username": "alice",
                    "api_key": "second"
                }
            ]),
        );
        let incoming = serde_json::json!({
            "accounts": {
                "saved": [
                    {
                        "id": "",
                        "host": "10.0.0.5",
                        "port": 8181,
                        "username": "alice",
                        "api_key": ""
                    }
                ]
            }
        });

        let merged = merge_into(&current, &incoming, &defaults);
        let accounts = get_path(&merged, "accounts.saved")
            .and_then(|v| v.as_array())
            .expect("accounts");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0]["api_key"], "");
    }

    #[test]
    fn absent_schema_version_is_allowed() {
        init_test();
        assert!(validate_schema_version(&serde_json::json!({})).is_ok());
        assert!(validate_schema_version(&serde_json::json!({"server": {"port": 8181}})).is_ok());
    }

    #[test]
    fn present_schema_version_must_be_the_current_unsigned_integer() {
        init_test();
        assert!(
            validate_schema_version(&serde_json::json!({"schema_version": schema().version}))
                .is_ok()
        );

        let rejected = [
            serde_json::json!({"schema_version": schema().version + 1}),
            serde_json::json!({"schema_version": "1"}),
            serde_json::json!({"schema_version": 1.5}),
            serde_json::json!({"schema_version": -1}),
            serde_json::json!({"schema_version": true}),
            serde_json::json!({"schema_version": null}),
        ];
        for value in rejected {
            let err = validate_schema_version(&value)
                .expect_err("non-current schema_version should be rejected");
            assert_eq!(err.expected, schema().version);
            assert!(
                is_version_mismatch(&anyhow::Error::new(err)),
                "invalid schema_version must take the read-only path, not the overwrite path"
            );
        }
    }

    #[test]
    fn schema_toml_yields_the_same_schema() {
        init_test();
        assert_eq!(schema().version, 1);
        assert_eq!(
            schema()
                .spec("library.organization.naming_pattern")
                .and_then(|spec| spec.default.as_str())
                .map(|value| value.contains("{album_artist")),
            Some(true)
        );
    }

    #[test]
    fn default_document_round_trips_through_toml() {
        init_test();
        let text = toml::to_string_pretty(&drop_nulls(default_settings())).expect("serialize");
        let parsed: Value = toml::from_str(&text).expect("parse");
        assert_eq!(
            get_path(&parsed, "schema_version").and_then(|v| v.as_u64()),
            Some(schema().version)
        );
        assert_eq!(
            get_path(&parsed, "server.port").and_then(|v| v.as_u64()),
            Some(8181)
        );
        assert_eq!(
            get_path(&parsed, "accounts.saved").map(|v| v.is_array()),
            Some(true)
        );
    }

    #[test]
    fn saved_accounts_round_trip_as_tables() {
        init_test();
        let mut document = default_settings();
        set_path(
            &mut document,
            "accounts.saved",
            serde_json::json!([{
                "id": "user-1",
                "host": "127.0.0.1",
                "port": 8181,
                "username": "alice",
                "display_name": "Alice",
                "label": "alice@localhost",
                "role": "admin",
                "api_key": "secret"
            }]),
        );

        let text = toml::to_string_pretty(&drop_nulls(document)).expect("serialize");
        assert!(text.contains("[[accounts.saved]]"));
        let parsed: Value = toml::from_str(&text).expect("parse");
        assert_eq!(
            get_path(&parsed, "accounts.saved")
                .and_then(|v| v.as_array())
                .and_then(|accounts| accounts.first())
                .and_then(|account| account.get("username"))
                .and_then(|v| v.as_str()),
            Some("alice")
        );
    }

    #[test]
    fn layering_is_defaults_then_file_then_environment() {
        init_test();
        let file = serde_json::json!({
            "server": { "port": 9000 },
            "integrations": { "primary": { "url": "http://file" } }
        });
        let env = environment_layer_from(|name| match name {
            "TEST_SERVER_PORT" => Some("9999".to_string()),
            "TEST_PRIMARY_URL" => Some("http://env".to_string()),
            _ => None,
        });

        let merged = layer_config(&file, &env).expect("merge");
        assert_eq!(
            get_path(&merged, "server.port").and_then(|v| v.as_u64()),
            Some(9999)
        );
        assert_eq!(
            get_path(&merged, "integrations.primary.url").and_then(|v| v.as_str()),
            Some("http://env")
        );
        assert_eq!(
            get_path(&merged, "integrations.secondary.url").and_then(|v| v.as_str()),
            Some("")
        );
    }

    #[test]
    fn a_partial_table_keeps_sibling_defaults() {
        init_test();
        let file = serde_json::json!({"server": {"port": 9000}});
        let merged = layer_config(&file, &Value::Object(Map::new())).expect("merge");
        assert_eq!(
            get_path(&merged, "server.port").and_then(|v| v.as_u64()),
            Some(9000)
        );
        assert_eq!(
            get_path(&merged, "server.host").and_then(|v| v.as_str()),
            Some("127.0.0.1")
        );
    }

    #[test]
    fn unknown_keys_survive_layering() {
        init_test();
        let file = serde_json::json!({"custom": {"flag": true}});
        let merged = layer_config(&file, &Value::Object(Map::new())).expect("merge");
        assert_eq!(
            get_path(&merged, "custom.flag").and_then(|v| v.as_bool()),
            Some(true)
        );
    }

    #[test]
    fn invalid_environment_port_falls_back_to_the_schema_default() {
        init_test();
        for invalid in ["not-a-number", "0", "65536", "-1", ""] {
            let env = environment_layer_from(|name| match name {
                "TEST_SERVER_PORT" => Some(invalid.to_string()),
                _ => None,
            });
            assert!(
                env.as_object().map(|map| map.is_empty()).unwrap_or(false),
                "`{invalid}` should not be accepted as a port"
            );

            let merged = layer_config(&Value::Object(Map::new()), &env).expect("merge");
            assert_eq!(
                get_path(&merged, "server.port").and_then(|v| v.as_u64()),
                Some(8181)
            );
        }
    }

    #[test]
    fn drop_nulls_removes_object_and_array_nulls() {
        init_test();
        let value = serde_json::json!({
            "keep": 1,
            "drop": null,
            "nested": {"drop": null, "keep": "yes"},
            "list": [1, null, {"drop": null, "keep": true}]
        });
        let cleaned = drop_nulls(value);
        assert!(cleaned.get("drop").is_none());
        assert!(cleaned["nested"].get("drop").is_none());
        assert_eq!(cleaned["list"].as_array().map(|list| list.len()), Some(2));
        assert!(cleaned["list"][1].get("drop").is_none());
    }

    fn test_key() -> KeyBytes {
        let slot = crate::master_key::MasterKeySlot::new();
        slot.set(crate::master_key::MasterKey::from_hex(&"11".repeat(32)).expect("key"))
            .expect("set key");
        slot.bytes().expect("key bytes")
    }

    #[test]
    fn secrets_round_trip_through_the_config_writer() {
        init_test();
        let key = test_key();
        let mut document = default_settings();
        set_path(
            &mut document,
            "integrations.primary.api_key",
            Value::String("primary-secret".to_string()),
        );
        set_path(
            &mut document,
            "integrations.secondary.api_key",
            Value::String("secondary-secret".to_string()),
        );
        set_path(
            &mut document,
            "integrations.primary.url",
            Value::String("http://primary".to_string()),
        );
        set_path(
            &mut document,
            "accounts.saved",
            serde_json::json!([{
                "id": "user-1",
                "host": "127.0.0.1",
                "api_key": "account-secret"
            }]),
        );

        let text = config_to_toml(&document, &key).expect("serialize");
        let written: Value = toml::from_str(&text).expect("parse");
        for path in [
            "integrations.primary.api_key",
            "integrations.secondary.api_key",
        ] {
            let stored = get_path(&written, path)
                .and_then(|v| v.as_str())
                .expect("secret");
            assert!(stored.starts_with("NDK:"), "`{path}` was not encrypted");
        }
        let account_key = written["accounts"]["saved"][0]["api_key"]
            .as_str()
            .expect("account key");
        assert!(account_key.starts_with("NDK:"));
        assert_eq!(
            get_path(&written, "integrations.primary.url").and_then(|v| v.as_str()),
            Some("http://primary")
        );

        let mut loaded = written.clone();
        decrypt_secret_values(&mut loaded, &key);
        assert_eq!(
            get_path(&loaded, "integrations.primary.api_key").and_then(|v| v.as_str()),
            Some("primary-secret")
        );
        assert_eq!(
            get_path(&loaded, "integrations.secondary.api_key").and_then(|v| v.as_str()),
            Some("secondary-secret")
        );
        assert_eq!(
            loaded["accounts"]["saved"][0]["api_key"].as_str(),
            Some("account-secret")
        );

        let rewritten = config_to_toml(&written, &key).expect("serialize again");
        assert_eq!(text, rewritten, "already encrypted values must not change");
    }

    #[test]
    fn empty_secrets_are_not_encrypted() {
        init_test();
        let key = test_key();
        let mut document = default_settings();
        set_path(
            &mut document,
            "integrations.primary.api_key",
            Value::String(String::new()),
        );

        let text = config_to_toml(&document, &key).expect("serialize");
        let written: Value = toml::from_str(&text).expect("parse");
        assert_eq!(
            get_path(&written, "integrations.primary.api_key").and_then(|v| v.as_str()),
            Some("")
        );
    }

    #[tokio::test]
    async fn corrupt_toml_is_a_config_parse_error() {
        init_test();
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config.toml");
        tokio::fs::write(&path, "[[[not toml")
            .await
            .expect("seed file");

        let err = match load_config(path.to_string_lossy().into_owned(), None).await {
            Ok(_) => panic!("corrupt file must not load"),
            Err(e) => e,
        };
        assert!(err.downcast_ref::<ConfigParseError>().is_some());
        let parse_error = err
            .downcast_ref::<ConfigParseError>()
            .expect("config parse error");
        assert!(!parse_error.reason.contains("[[[not toml"));
        assert!(is_unusable_config(&err));
    }

    #[tokio::test]
    async fn load_default_config_creates_a_toml_file_on_first_run() {
        init_test();
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config/config.toml");

        let config = load_default_config(path.to_string_lossy().into_owned())
            .await
            .expect("default config");
        assert!(config.writable);

        let text = tokio::fs::read_to_string(&path).await.expect("read");
        assert!(text.contains("schema_version"));
        assert!(text.contains("[server]"));
        assert!(text.contains("[downloads]"));
        assert!(!dir.path().join("config/config.json").exists());
    }
}
