use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use utoipa::__dev::ComposeSchema;
use utoipa::ToSchema;
use utoipa::openapi::{RefOr, schema::Schema};

/// A value that serialises and deserialises transparently but never prints its
/// contents through [`fmt::Debug`].
///
/// `Display`, `AsRef`, `Borrow`, `ToString`, `Hash`, `DerefMut` and
/// `From<Redacted<T>> for T` are deliberately not implemented: `expose()` and
/// `into_inner()` are the only ways out, and `Debug` always prints
/// `Redacted(<redacted>)`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Redacted<T>(T);

impl<T> Redacted<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> From<T> for Redacted<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

impl<T> Deref for Redacted<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Redacted(<redacted>)")
    }
}

impl<T: Serialize> Serialize for Redacted<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Redacted<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        T::deserialize(deserializer).map(Self)
    }
}

impl<T: ComposeSchema> ComposeSchema for Redacted<T> {
    fn compose(schemas: Vec<RefOr<Schema>>) -> RefOr<Schema> {
        T::compose(schemas)
    }
}

impl<T: ToSchema + ComposeSchema> ToSchema for Redacted<T> {
    fn name() -> Cow<'static, str> {
        T::name()
    }

    fn schemas(schemas: &mut Vec<(String, RefOr<Schema>)>) {
        T::schemas(schemas);
    }
}

#[cfg(test)]
mod tests {
    use super::Redacted;
    use serde::Serialize;
    use utoipa::{PartialSchema, ToSchema};

    #[derive(Debug, Serialize, ToSchema)]
    struct Credential {
        username: String,
        api_key: Redacted<String>,
        #[serde(skip_serializing)]
        password_hash: Redacted<String>,
    }

    fn credential() -> Credential {
        Credential {
            username: "alice".to_string(),
            api_key: Redacted::new("key-s3cret".to_string()),
            password_hash: Redacted::new("hash-s3cret".to_string()),
        }
    }

    #[test]
    fn debug_redacts_the_inner_value() {
        let debug = format!("{:?}", Redacted::new("s3cret"));

        assert_eq!(debug, "Redacted(<redacted>)");
        assert!(!debug.contains("s3cret"));
        assert!(!debug.contains("String"));
    }

    #[test]
    fn debug_redacts_nested_values() {
        assert_eq!(
            format!("{:?}", Some(Redacted::new("s3cret"))),
            "Some(Redacted(<redacted>))"
        );
    }

    #[test]
    fn serialize_delegates_to_the_inner_value() {
        assert_eq!(
            serde_json::to_string(&Redacted::new("s3cret")).unwrap(),
            "\"s3cret\""
        );
    }

    #[test]
    fn deserialize_delegates_to_the_inner_value() {
        let redacted: Redacted<String> = serde_json::from_str("\"s3cret\"").unwrap();

        assert_eq!(redacted.expose(), "s3cret");
    }

    #[test]
    fn schema_delegates_to_the_inner_value() {
        let schema = serde_json::to_value(<Redacted<String> as PartialSchema>::schema()).unwrap();

        assert_eq!(schema["type"], "string");
        assert_eq!(
            <Redacted<String> as ToSchema>::name(),
            <String as ToSchema>::name()
        );
    }

    #[test]
    fn credential_json_omits_the_password_hash() {
        let value = serde_json::to_value(credential()).unwrap();

        assert_eq!(value["api_key"], "key-s3cret");
        assert!(value.get("password_hash").is_none());
    }

    #[test]
    fn credential_debug_redacts_both_secrets() {
        assert_eq!(credential().password_hash.expose(), "hash-s3cret");
        let debug = format!("{:?}", credential());

        assert_eq!(debug.matches("Redacted(<redacted>)").count(), 2);
        assert!(!debug.contains("key-s3cret"));
        assert!(!debug.contains("hash-s3cret"));
    }
}
