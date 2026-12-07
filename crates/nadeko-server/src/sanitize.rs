//! HTTP payload sanitization for URLs, JSON bodies, and headers.

use axum::http::{HeaderMap, HeaderValue};
use serde_json::Value;

pub use nadeko_core::sensitive::{SENSITIVE_FIELDS, is_sensitive_field, sensitive_field_variants};

pub const REDACTED: &str = "REDACTED";

pub fn urlencoded(input: &str) -> Option<String> {
    let mut changed = false;
    let mut serializer = form_urlencoded::Serializer::new(String::new());

    for (key, value) in form_urlencoded::parse(input.as_bytes()) {
        if is_sensitive_field(&key) {
            changed = true;
            serializer.append_pair(&key, REDACTED);
        } else {
            serializer.append_pair(&key, &value);
        }
    }

    changed.then(|| serializer.finish())
}

pub fn json(value: &mut Value) -> bool {
    match value {
        Value::Object(map) => {
            let mut changed = false;
            for (key, value) in map.iter_mut() {
                if is_sensitive_field(key) {
                    *value = Value::String(REDACTED.to_owned());
                    changed = true;
                } else {
                    changed |= json(value);
                }
            }
            changed
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= json(item);
            }
            changed
        }
        _ => false,
    }
}

pub fn json_text(input: &str) -> Option<String> {
    let mut value: Value = serde_json::from_str(input).ok()?;
    if !json(&mut value) {
        return None;
    }
    serde_json::to_string(&value).ok()
}

pub fn headers(headers: &mut HeaderMap) -> bool {
    let sensitive: Vec<_> = headers
        .keys()
        .filter(|name| is_sensitive_field(name.as_str()))
        .cloned()
        .collect();

    let changed = !sensitive.is_empty();
    for name in sensitive {
        headers.insert(name, HeaderValue::from_static(REDACTED));
    }
    changed
}

pub fn field(name: &str, _value: &str) -> Option<&'static str> {
    is_sensitive_field(name).then_some(REDACTED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn redacts_sensitive_urlencoded_values() {
        assert_eq!(
            urlencoded("token=secret&bitrate=128"),
            Some("token=REDACTED&bitrate=128".to_string())
        );
        assert_eq!(
            urlencoded("bitrate=128&accessToken=secret&quality=high"),
            Some("bitrate=128&accessToken=REDACTED&quality=high".to_string())
        );
        assert_eq!(
            urlencoded("url=https%3A%2F%2Fexample.com%2F%3Ftoken%3Dsecret"),
            Some("url=REDACTED".to_string())
        );
    }

    #[test]
    fn redacts_percent_encoded_and_case_variant_fields() {
        assert_eq!(
            urlencoded("to%6Ben=secret"),
            Some("token=REDACTED".to_string())
        );
        assert_eq!(
            urlencoded("TOKEN=first&token=second"),
            Some("TOKEN=REDACTED&token=REDACTED".to_string())
        );
    }

    #[test]
    fn leaves_safe_urlencoded_untouched() {
        assert_eq!(urlencoded("bitrate=128&quality=high"), None);
        assert_eq!(urlencoded("id=track-1&q=hello+world"), None);
    }

    #[test]
    fn redacts_json_recursively() {
        let mut value = serde_json::json!({
            "accessToken": "secret",
            "user": {
                "apiKey": "secret",
                "name": "listener"
            },
            "items": [
                {"password": "secret"},
                {"bitrate": 128}
            ]
        });

        assert!(json(&mut value));
        assert_eq!(value["accessToken"], REDACTED);
        assert_eq!(value["user"]["apiKey"], REDACTED);
        assert_eq!(value["user"]["name"], "listener");
        assert_eq!(value["items"][0]["password"], REDACTED);
        assert_eq!(value["items"][1]["bitrate"].as_u64(), Some(128));
    }

    #[test]
    fn leaves_safe_json_untouched() {
        let mut value = serde_json::json!({
            "urlPath": "/api/nadeko/library/tracks",
            "tokenizer": "wordpiece",
            "apiKeys": 3
        });

        assert!(!json(&mut value));
    }

    #[test]
    fn redacts_json_text_and_reports_no_change() {
        assert_eq!(
            json_text(r#"{"AccessToken":"secret","bitrate":128}"#),
            Some(r#"{"AccessToken":"REDACTED","bitrate":128}"#.to_string())
        );
        assert_eq!(json_text(r#"{"bitrate":128}"#), None);
        assert_eq!(json_text("not json"), None);
    }

    #[test]
    fn redacts_sensitive_headers_only() {
        let mut map = HeaderMap::new();
        map.insert("authorization", HeaderValue::from_static("Bearer secret"));
        map.insert("x-api-key", HeaderValue::from_static("secret"));
        map.insert("content-type", HeaderValue::from_static("application/json"));

        assert!(headers(&mut map));
        assert_eq!(map["authorization"], REDACTED);
        assert_eq!(map["x-api-key"], REDACTED);
        assert_eq!(map["content-type"], "application/json");
    }

    #[test]
    fn redacts_sensitive_named_fields() {
        assert_eq!(field("accessToken", "secret"), Some(REDACTED));
        assert_eq!(field("bitrate", "128"), None);
    }
}
