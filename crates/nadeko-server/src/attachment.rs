//! Serving filesystem artifacts as HTTP downloads.
//!
//! Two halves of the same job: naming the download with a `Content-Disposition`
//! header, and materializing a directory as a zip this server can serve with
//! range support.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::HeaderValue;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use tempfile::TempPath;
use uuid::Uuid;

/// How long a built archive stays cached by default.
pub const DEFAULT_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Builds `attachment; filename="…"; filename*=UTF-8''…` for `filename`.
///
/// Header values are ASCII-only, so the plain `filename` parameter carries a
/// sanitized fallback and RFC 5987 `filename*` carries the real name. Clients
/// that understand RFC 5987 use the extended parameter; older ones fall back to
/// the ASCII approximation.
pub fn header(filename: &str) -> HeaderValue {
    let fallback: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let encoded = utf8_percent_encode(filename, NON_ALPHANUMERIC);

    HeaderValue::from_str(&format!(
        "attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("attachment"))
}

/// The archive on disk, shared by the cache and every caller holding a handle.
///
/// Dropping the last reference deletes the file, so evicting an entry only has
/// to drop the cache's reference to leave in-flight downloads working.
#[derive(Debug)]
struct Entry {
    path: PathBuf,
    filename: String,
    _guard: TempPath,
}

/// A cached entry plus the bookkeeping the cache mutates.
struct LiveEntry {
    entry: Arc<Entry>,
    last_used: tokio::time::Instant,
}

type Slot = Arc<tokio::sync::Mutex<Option<LiveEntry>>>;

/// A handle to a cached archive and the filename to offer it under.
///
/// Cloning is cheap and keeps the archive on disk alive: the last handle to
/// drop deletes the file. Expiring or purging a [`ZipCache`] entry only drops
/// the cache's reference, so a download already being served keeps reading from
/// a file that is still there.
#[derive(Debug, Clone)]
pub struct CachedArtifact(Arc<Entry>);

impl CachedArtifact {
    /// Path of the built archive.
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// Filename to offer the archive under.
    pub fn filename(&self) -> &str {
        &self.0.filename
    }
}

/// Archives directories into per-key zip files, one build per key.
///
/// Serving a directory as a single HTTP body means building an archive, and a
/// client that issues range requests would otherwise rebuild it for every part.
/// `ZipCache` builds each archive once and hands out a [`CachedArtifact`], so
/// `tower_http`'s `ServeFile` can serve ranges from one stable file.
///
/// A cleaner task expires each entry once it goes unused for the configured
/// TTL, and [`ZipCache::purge`] drops one on demand. Both only release the
/// cache's reference: the archive stays on disk while any returned artifact is
/// still alive.
pub struct ZipCache {
    dir: PathBuf,
    ttl: Mutex<Duration>,
    ttl_changed: tokio::sync::watch::Sender<u64>,
    slots: Mutex<HashMap<Uuid, Slot>>,
}

/// Normalizes a configured TTL, treating `None` and zero as [`DEFAULT_TTL`].
pub fn effective_ttl(ttl: Option<Duration>) -> Duration {
    ttl.filter(|ttl| !ttl.is_zero()).unwrap_or(DEFAULT_TTL)
}

impl ZipCache {
    /// Creates a cache inside `dir`.
    ///
    /// The directory is dedicated to this cache: archives left behind by an
    /// interrupted run are removed.
    ///
    /// `ttl` is how long an archive survives without being requested again;
    /// `None` (or zero) falls back to [`DEFAULT_TTL`].
    pub fn new(dir: impl Into<PathBuf>, ttl: Option<Duration>) -> std::io::Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        remove_leftover_archives(&dir);
        let (ttl_changed, _) = tokio::sync::watch::channel(0u64);
        Ok(Self {
            dir,
            ttl: Mutex::new(effective_ttl(ttl)),
            ttl_changed,
            slots: Mutex::new(HashMap::new()),
        })
    }

    /// Changes how long an archive survives without being requested again.
    ///
    /// `None` (or zero) falls back to [`DEFAULT_TTL`], like [`ZipCache::new`].
    /// Cached archives are re-evaluated against the new TTL and their cleaners
    /// wake immediately. Calling this with the current effective TTL is a
    /// no-op, so unrelated settings changes do not extend deadlines.
    pub async fn set_ttl(&self, ttl: Option<Duration>) {
        let ttl = effective_ttl(ttl);
        {
            let mut current = self
                .ttl
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *current == ttl {
                return;
            }
            *current = ttl;
        }
        self.ttl_changed
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// Currently applied archive TTL.
    pub fn ttl(&self) -> Duration {
        *self
            .ttl
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Returns the archive for `id`, building it from `source` on first use.
    ///
    /// Concurrent calls for the same `id` share a single build. Every call
    /// postpones the expiry deadline, so archives in active use stay cached.
    pub async fn get_or_build(
        self: &Arc<Self>,
        id: Uuid,
        source: &Path,
    ) -> anyhow::Result<CachedArtifact> {
        let slot = self.slot(id);
        let mut guard = slot.lock().await;

        let ttl = self.ttl();
        let now = tokio::time::Instant::now();
        if let Some(live) = guard.as_mut() {
            if now < live.last_used + ttl {
                live.last_used = now;
                return Ok(CachedArtifact(Arc::clone(&live.entry)));
            }
            *guard = None;
        }

        let dir = self.dir.clone();
        let source = source.to_path_buf();
        let (temp_path, filename) =
            tokio::task::spawn_blocking(move || build_archive(&dir, &source, id))
                .await
                .map_err(|error| anyhow::anyhow!("zip task panicked: {error}"))??;

        let entry = Arc::new(Entry {
            path: temp_path.to_path_buf(),
            filename,
            _guard: temp_path,
        });
        *guard = Some(LiveEntry {
            entry: Arc::clone(&entry),
            last_used: tokio::time::Instant::now(),
        });
        drop(guard);

        self.spawn_cleaner(id, &entry.path);
        Ok(CachedArtifact(entry))
    }

    /// Drops the cache's reference to the archive for `id`.
    ///
    /// The file is deleted once the last [`CachedArtifact`] handed out for it is
    /// dropped, so in-flight downloads keep working.
    pub async fn purge(&self, id: Uuid) {
        let slot = self.slot(id);
        let mut guard = slot.lock().await;
        *guard = None;
    }

    fn slot(&self, id: Uuid) -> Slot {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        slots.entry(id).or_default().clone()
    }

    fn spawn_cleaner(self: &Arc<Self>, id: Uuid, path: &Path) {
        let cache = Arc::clone(self);
        let path = path.to_path_buf();
        tokio::spawn(async move {
            let mut ttl_changed = cache.ttl_changed.subscribe();
            loop {
                let slot = cache.slot(id);
                let mut guard = slot.lock().await;
                let Some(live) = guard.as_ref() else {
                    return;
                };
                if live.entry.path != path {
                    return;
                }

                let deadline = live.last_used + cache.ttl();
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    *guard = None;
                    return;
                }

                let remaining = deadline.saturating_duration_since(now);
                drop(guard);
                tokio::select! {
                    _ = tokio::time::sleep(remaining) => {}
                    changed = ttl_changed.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                }
            }
        });
    }
}

fn build_archive(dir: &Path, source: &Path, id: Uuid) -> anyhow::Result<(TempPath, String)> {
    let mut temp = tempfile::Builder::new()
        .prefix(&format!("{id}-"))
        .suffix(".zip")
        .tempfile_in(dir)?;

    {
        let mut zip = zip::ZipWriter::new(temp.as_file_mut());
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Zstd)
            .compression_level(Some(9));

        for entry in walkdir::WalkDir::new(source) {
            let entry = entry?;
            let path = entry.path();
            let name = path.strip_prefix(source).unwrap_or(path);

            if path.is_file() {
                zip.start_file(name.to_string_lossy(), options)?;
                let mut file = std::fs::File::open(path)?;
                std::io::copy(&mut file, &mut zip)?;
            } else if !name.as_os_str().is_empty() {
                zip.add_directory(name.to_string_lossy(), options)?;
            }
        }

        zip.finish()?;
    }

    let filename = format!("{}.zip", archive_name(source));
    Ok((temp.into_temp_path(), filename))
}

fn archive_name(source: &Path) -> String {
    source
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("download")
        .to_string()
}

fn remove_leftover_archives(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("zip"))
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header as http_header};
    use tower_http::services::fs::ServeFile;

    fn cache() -> (tempfile::TempDir, Arc<ZipCache>) {
        let dir = tempfile::tempdir().expect("cache dir");
        let cache = Arc::new(ZipCache::new(dir.path(), None).expect("zip cache"));
        (dir, cache)
    }

    fn cache_with_ttl(ttl: Option<Duration>) -> (tempfile::TempDir, Arc<ZipCache>) {
        let dir = tempfile::tempdir().expect("cache dir");
        let cache = Arc::new(ZipCache::new(dir.path(), ttl).expect("zip cache"));
        (dir, cache)
    }

    async fn settle() {
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
    }

    fn source(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("source dir");
        for (name, contents) in files {
            let path = dir.path().join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("parent dir");
            }
            std::fs::write(path, contents).expect("write file");
        }
        dir
    }

    #[test]
    fn encodes_unicode_in_the_extended_parameter() {
        let value = header("日本語 \"test\".zip");
        let text = value.to_str().expect("ascii header");

        assert!(text.starts_with("attachment; filename=\""));
        assert!(text.contains("filename*=UTF-8''"));
        assert!(text.contains("%E6%97%A5%E6%9C%AC%E8%AA%9E"));
        assert!(!text.contains('日'));
    }

    #[test]
    fn quotes_and_backslashes_are_neutralized_in_the_fallback() {
        let value = header("a\"b\\c.mkv");
        let text = value.to_str().expect("ascii header");

        assert!(text.contains("filename=\"a_b_c.mkv\""));
        assert!(text.contains("filename*=UTF-8''a%22b%5Cc%2Emkv"));
    }

    #[test]
    fn plain_ascii_names_round_trip_both_parameters() {
        let value = header("episode.mkv");
        let text = value.to_str().expect("ascii header");

        assert_eq!(
            text,
            "attachment; filename=\"episode.mkv\"; filename*=UTF-8''episode%2Emkv"
        );
    }

    #[tokio::test]
    async fn reuses_an_existing_archive() {
        let (_cache_dir, cache) = cache();
        let source = source(&[("episode.mkv", b"video")]);
        let id = Uuid::new_v4();

        let first = cache.get_or_build(id, source.path()).await.expect("build");
        assert!(first.path().exists());
        assert!(first.filename().ends_with(".zip"));

        let second = cache.get_or_build(id, source.path()).await.expect("reuse");
        assert_eq!(first.path(), second.path());
    }

    #[tokio::test]
    async fn concurrent_requests_share_one_build() {
        let (cache_dir, cache) = cache();
        let source = source(&[("episode.mkv", b"video")]);
        let id = Uuid::new_v4();

        let (first, second) = tokio::join!(
            cache.get_or_build(id, source.path()),
            cache.get_or_build(id, source.path())
        );

        assert_eq!(first.expect("first").path(), second.expect("second").path());
        assert_eq!(
            std::fs::read_dir(cache_dir.path())
                .expect("read dir")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn archive_contains_the_source_tree() {
        let (_cache_dir, cache) = cache();
        let source = source(&[("episode.mkv", b"video"), ("subs/episode.srt", b"subs")]);

        let artifact = cache
            .get_or_build(Uuid::new_v4(), source.path())
            .await
            .expect("build");

        let mut archive =
            zip::ZipArchive::new(std::fs::File::open(artifact.path()).expect("open archive"))
                .expect("valid archive");
        let mut names = Vec::new();
        for index in 0..archive.len() {
            names.push(
                archive
                    .by_index(index)
                    .expect("archive entry")
                    .name()
                    .to_string(),
            );
        }
        names.sort();

        assert_eq!(names, vec!["episode.mkv", "subs/", "subs/episode.srt"]);
    }

    #[tokio::test]
    async fn archives_use_zstd() {
        let (_cache_dir, cache) = cache();
        let contents = [b'a'; 64 * 1024];
        let source = source(&[("episode.mkv", &contents)]);

        let artifact = cache
            .get_or_build(Uuid::new_v4(), source.path())
            .await
            .expect("build");

        let mut archive =
            zip::ZipArchive::new(std::fs::File::open(artifact.path()).expect("open archive"))
                .expect("valid archive");
        let entry = archive.by_index(0).expect("archive entry");

        assert_eq!(entry.compression(), zip::CompressionMethod::Zstd);
        assert!(entry.compressed_size() < entry.size() / 2);
    }

    #[test]
    fn ttl_falls_back_to_the_default() {
        let dir = tempfile::tempdir().expect("cache dir");

        assert_eq!(
            ZipCache::new(dir.path(), None).expect("zip cache").ttl(),
            DEFAULT_TTL
        );
        assert_eq!(
            ZipCache::new(dir.path(), Some(Duration::ZERO))
                .expect("zip cache")
                .ttl(),
            DEFAULT_TTL
        );
        assert_eq!(
            ZipCache::new(dir.path(), Some(Duration::from_secs(5)))
                .expect("zip cache")
                .ttl(),
            Duration::from_secs(5)
        );
    }

    #[tokio::test]
    async fn set_ttl_falls_back_to_the_default() {
        let (_cache_dir, cache) = cache();

        cache.set_ttl(None).await;
        assert_eq!(cache.ttl(), DEFAULT_TTL);

        cache.set_ttl(Some(Duration::ZERO)).await;
        assert_eq!(cache.ttl(), DEFAULT_TTL);
    }

    #[tokio::test(start_paused = true)]
    async fn set_ttl_shortens_the_deadline_of_cached_archives() {
        let (_cache_dir, cache) = cache_with_ttl(Some(Duration::from_secs(10)));
        let source = source(&[("episode.mkv", b"video")]);
        let id = Uuid::new_v4();

        let artifact = cache.get_or_build(id, source.path()).await.expect("build");
        let path = artifact.path().to_path_buf();
        drop(artifact);

        cache.set_ttl(Some(Duration::from_secs(2))).await;
        tokio::time::advance(Duration::from_secs(3)).await;
        settle().await;

        assert!(!path.exists());
    }

    #[tokio::test(start_paused = true)]
    async fn set_ttl_extends_the_deadline_of_cached_archives() {
        let (_cache_dir, cache) = cache_with_ttl(Some(Duration::from_secs(2)));
        let source = source(&[("episode.mkv", b"video")]);
        let id = Uuid::new_v4();

        let artifact = cache.get_or_build(id, source.path()).await.expect("build");
        let path = artifact.path().to_path_buf();
        drop(artifact);

        cache.set_ttl(Some(Duration::from_secs(10))).await;
        tokio::time::advance(Duration::from_secs(5)).await;
        settle().await;
        assert!(path.exists());

        tokio::time::advance(Duration::from_secs(6)).await;
        settle().await;
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn set_ttl_does_not_wait_for_a_busy_slot() {
        let (_cache_dir, cache) = cache();
        let slot = cache.slot(Uuid::new_v4());
        let guard = slot.lock().await;

        tokio::time::timeout(
            Duration::from_secs(1),
            cache.set_ttl(Some(Duration::from_secs(5))),
        )
        .await
        .expect("set_ttl must not wait for in-progress builds");
        assert_eq!(cache.ttl(), Duration::from_secs(5));
        drop(guard);
    }

    #[tokio::test(start_paused = true)]
    async fn set_ttl_same_value_preserves_deadlines() {
        let (_cache_dir, cache) = cache_with_ttl(Some(Duration::from_secs(10)));
        let source = source(&[("episode.mkv", b"video")]);
        let id = Uuid::new_v4();

        let artifact = cache.get_or_build(id, source.path()).await.expect("build");
        let path = artifact.path().to_path_buf();
        drop(artifact);

        tokio::time::advance(Duration::from_secs(6)).await;
        settle().await;
        cache.set_ttl(Some(Duration::from_secs(10))).await;

        tokio::time::advance(Duration::from_secs(5)).await;
        settle().await;
        assert!(!path.exists());
    }

    #[tokio::test(start_paused = true)]
    async fn ttl_expires_an_unused_archive() {
        let (_cache_dir, cache) = cache_with_ttl(Some(Duration::from_secs(10)));
        let source = source(&[("episode.mkv", b"video")]);

        let artifact = cache
            .get_or_build(Uuid::new_v4(), source.path())
            .await
            .expect("build");
        let path = artifact.path().to_path_buf();
        drop(artifact);

        tokio::time::advance(Duration::from_secs(9)).await;
        settle().await;
        assert!(path.exists());

        tokio::time::advance(Duration::from_secs(2)).await;
        settle().await;
        assert!(!path.exists());
    }

    #[tokio::test(start_paused = true)]
    async fn ttl_slides_while_the_archive_is_used() {
        let (_cache_dir, cache) = cache_with_ttl(Some(Duration::from_secs(10)));
        let source = source(&[("episode.mkv", b"video")]);
        let id = Uuid::new_v4();

        let artifact = cache.get_or_build(id, source.path()).await.expect("build");
        let path = artifact.path().to_path_buf();
        drop(artifact);

        for _ in 0..3 {
            tokio::time::advance(Duration::from_secs(9)).await;
            settle().await;
            assert!(path.exists());

            let again = cache.get_or_build(id, source.path()).await.expect("touch");
            assert_eq!(again.path(), path);
            drop(again);
        }

        tokio::time::advance(Duration::from_secs(11)).await;
        settle().await;
        assert!(!path.exists());
    }

    #[tokio::test(start_paused = true)]
    async fn get_or_build_rebuilds_an_expired_entry_before_cleanup() {
        let (_cache_dir, cache) = cache_with_ttl(Some(Duration::from_secs(10)));
        let source = source(&[("episode.mkv", b"video")]);
        let id = Uuid::new_v4();

        let (temp_path, filename) =
            build_archive(&cache.dir, source.path(), id).expect("build archive");
        let old_path = temp_path.to_path_buf();
        let entry = Arc::new(Entry {
            path: old_path.clone(),
            filename,
            _guard: temp_path,
        });
        let old_handle = CachedArtifact(Arc::clone(&entry));
        *cache.slot(id).lock().await = Some(LiveEntry {
            entry,
            last_used: tokio::time::Instant::now(),
        });

        tokio::time::advance(Duration::from_secs(11)).await;

        let fresh = cache
            .get_or_build(id, source.path())
            .await
            .expect("rebuild");
        assert_ne!(fresh.path(), old_path);
        assert!(old_path.exists());

        drop(old_handle);
        assert!(!old_path.exists());
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_keeps_the_archive_alive_for_live_handles() {
        let (_cache_dir, cache) = cache_with_ttl(Some(Duration::from_secs(10)));
        let source = source(&[("episode.mkv", b"video")]);
        let id = Uuid::new_v4();

        let artifact = cache.get_or_build(id, source.path()).await.expect("build");
        let path = artifact.path().to_path_buf();

        tokio::time::advance(Duration::from_secs(11)).await;
        settle().await;
        assert!(path.exists());

        let rebuilt = cache
            .get_or_build(id, source.path())
            .await
            .expect("rebuild after expiry");
        assert_ne!(rebuilt.path(), path);

        drop(artifact);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn purge_keeps_the_archive_alive_for_live_handles() {
        let (_cache_dir, cache) = cache();
        let source = source(&[("episode.mkv", b"video")]);
        let id = Uuid::new_v4();

        let artifact = cache.get_or_build(id, source.path()).await.expect("build");
        let path = artifact.path().to_path_buf();

        cache.purge(id).await;
        assert!(path.exists());

        drop(artifact);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn purge_deletes_the_archive_without_handles() {
        let (_cache_dir, cache) = cache();
        let source = source(&[("episode.mkv", b"video")]);
        let id = Uuid::new_v4();

        let artifact = cache.get_or_build(id, source.path()).await.expect("build");
        let path = artifact.path().to_path_buf();
        drop(artifact);

        cache.purge(id).await;
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn archive_supports_range_requests() {
        let (_cache_dir, cache) = cache();
        let source = source(&[("episode.mkv", b"video")]);

        let artifact = cache
            .get_or_build(Uuid::new_v4(), source.path())
            .await
            .expect("build");

        let mut service = ServeFile::new(artifact.path());
        let request = Request::builder()
            .uri("/")
            .header(http_header::RANGE, "bytes=0-3")
            .body(Body::empty())
            .expect("request");
        let response = service.try_call(request).await.expect("serve archive");

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    }
}
