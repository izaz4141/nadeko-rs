use std::path::{Path, PathBuf};

/// Process-wide root for an app's config, data, and downloads.
///
/// The concrete home path is app policy: each app constructs `Paths` from its
/// own environment variable and default, then passes it to shared services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    home: PathBuf,
}

impl Paths {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into() }
    }

    /// Reads `env_var`, falling back to `default_home` when it is unset or
    /// blank.
    pub fn from_env(env_var: &str, default_home: impl Into<PathBuf>) -> Self {
        let home = std::env::var(env_var)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| default_home.into().to_string_lossy().into_owned());
        Self::new(home)
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn config_dir(&self) -> PathBuf {
        self.home.join("config")
    }

    pub fn master_key_path(&self) -> PathBuf {
        self.config_dir().join("master.key")
    }

    pub fn config_path(&self) -> PathBuf {
        self.config_dir().join("config.toml")
    }

    pub fn data_dir(&self) -> PathBuf {
        self.home.join("data")
    }

    pub fn downloads_dir(&self) -> PathBuf {
        self.home.join("downloads")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_the_standard_layout() {
        let paths = Paths::new("/srv/nadeko");

        assert_eq!(paths.home(), Path::new("/srv/nadeko"));
        assert_eq!(paths.config_dir(), Path::new("/srv/nadeko/config"));
        assert_eq!(
            paths.master_key_path(),
            Path::new("/srv/nadeko/config/master.key")
        );
        assert_eq!(
            paths.config_path(),
            Path::new("/srv/nadeko/config/config.toml")
        );
        assert_eq!(paths.data_dir(), Path::new("/srv/nadeko/data"));
        assert_eq!(paths.downloads_dir(), Path::new("/srv/nadeko/downloads"));
    }

    #[test]
    fn env_var_overrides_the_default() {
        // SAFETY: single-threaded test; no other test reads this variable.
        unsafe { std::env::set_var("NADEKO_TEST_HOME", "/from-env") };
        let paths = Paths::from_env("NADEKO_TEST_HOME", "/default");
        unsafe { std::env::remove_var("NADEKO_TEST_HOME") };

        assert_eq!(paths.home(), Path::new("/from-env"));
    }

    #[test]
    fn blank_env_var_falls_back_to_the_default() {
        // SAFETY: single-threaded test; no other test reads this variable.
        unsafe { std::env::set_var("NADEKO_TEST_BLANK_HOME", "   ") };
        let paths = Paths::from_env("NADEKO_TEST_BLANK_HOME", "/default");
        unsafe { std::env::remove_var("NADEKO_TEST_BLANK_HOME") };

        assert_eq!(paths.home(), Path::new("/default"));
    }
}
