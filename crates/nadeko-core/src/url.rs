use crate::logger;
use anyhow::Result;
use percent_encoding::percent_decode_str;
use reqwest::{Client, Url, header};

pub async fn build_browser_client() -> Client {
    let mut headers = header::HeaderMap::new();

    headers.insert(
        header::USER_AGENT,
        header::HeaderValue::from_static("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"),
    );
    headers.insert(
        header::ACCEPT,
        header::HeaderValue::from_static(
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        ),
    );
    headers.insert(
        header::ACCEPT_LANGUAGE,
        header::HeaderValue::from_static("en-US,en;q=0.9"),
    );
    headers.insert(
        header::ACCEPT_ENCODING,
        header::HeaderValue::from_static("gzip, deflate, br"),
    );
    headers.insert(
        "sec-fetch-dest",
        header::HeaderValue::from_static("document"),
    );
    headers.insert(
        "sec-fetch-mode",
        header::HeaderValue::from_static("navigate"),
    );
    headers.insert("sec-fetch-site", header::HeaderValue::from_static("none"));
    headers.insert("sec-fetch-user", header::HeaderValue::from_static("?1"));
    headers.insert(
        "upgrade-insecure-requests",
        header::HeaderValue::from_static("1"),
    );

    Client::builder()
        .default_headers(headers)
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::limited(10))
        // .connect_timeout(Duration::from_secs(60))
        // .timeout(Duration::from_secs(300))
        .pool_idle_timeout(None)
        .tcp_keepalive(std::time::Duration::from_secs(60))
        .build()
        .expect("Failed to build reqwest client")
}

#[derive(Debug, Clone)]
pub struct UrlInfo {
    pub url: String,
    pub name: String,
    pub total_size: Option<u64>,
    pub accept_ranges: bool,
    pub content_type: Option<String>,
}

/// Probes `url` for its size, content type, and suggested filename.
///
/// With the `torrent` feature, magnet links and `.torrent` URLs are resolved
/// through a throwaway librqbit session instead of being downloaded.
pub async fn get_url_info(
    client: Client,
    url: &str,
    cookie: Option<String>,
    user_agent: Option<String>,
    _referer: Option<String>,
    headers: Option<Vec<(String, String)>>,
) -> Result<UrlInfo> {
    #[cfg(feature = "torrent")]
    {
        if is_magnet_url(url) {
            let (name, total_size) =
                resolve_torrent_info(librqbit::AddTorrent::from_url(url)).await?;

            return Ok(UrlInfo {
                url: url.to_string(),
                name,
                total_size,
                accept_ranges: true,
                content_type: Some("application/x-bittorrent".to_string()),
            });
        }

        if is_local_torrent_file(url) {
            let bytes = tokio::fs::read(url).await?;
            let (name, total_size) =
                resolve_torrent_info(librqbit::AddTorrent::from_bytes(bytes)).await?;

            return Ok(UrlInfo {
                url: url.to_string(),
                name,
                total_size,
                accept_ranges: true,
                content_type: Some("application/x-bittorrent".to_string()),
            });
        }
    }

    let mut request_headers = header::HeaderMap::new();
    for (name, value) in headers.unwrap_or_default() {
        let header_name = header::HeaderName::from_bytes(name.as_bytes())?;
        let header_value = header::HeaderValue::from_str(&value)?;
        request_headers.insert(header_name, header_value);
    }
    if let Some(c) = cookie.as_deref()
        && !request_headers.contains_key(header::COOKIE)
    {
        request_headers.insert(header::COOKIE, header::HeaderValue::from_str(c)?);
    }
    if let Some(ua) = user_agent.as_deref()
        && !request_headers.contains_key(header::USER_AGENT)
    {
        request_headers.insert(header::USER_AGENT, header::HeaderValue::from_str(ua)?);
    }

    // Try HEAD request first, fallback to GET with Range if it fails
    let response = match try_head_request(&client, url, request_headers.clone()).await {
        Ok(resp) => resp,
        Err(e) => {
            logger::warn(&format!(
                "HEAD request failed for {}: {}, falling back to GET with Range",
                url, e
            ));
            try_get_range_request(&client, url, request_headers.clone()).await?
        }
    };

    // Extract total size
    let total_size = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|hv| hv.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    // Extract accept-ranges header
    let accept_ranges = response
        .headers()
        .get(header::ACCEPT_RANGES)
        .and_then(|hv| hv.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("bytes"))
        .unwrap_or(false);

    // Extract content-type
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|hv| hv.to_str().ok())
        .map(|s| s.to_string());

    #[cfg(feature = "torrent")]
    if is_torrent_file(url, &content_type) {
        let bytes = client
            .get(url)
            .headers(request_headers.clone())
            .send()
            .await?
            .bytes()
            .await?;
        let (name, total_size) =
            resolve_torrent_info(librqbit::AddTorrent::from_bytes(bytes)).await?;

        return Ok(UrlInfo {
            url: url.to_string(),
            name,
            total_size,
            accept_ranges: true,
            content_type: Some("application/x-bittorrent".to_string()),
        });
    }

    // Extract filename from Content-Disposition or URL path
    let name = response
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .and_then(|hv| hv.to_str().ok())
        .and_then(filename_from_content_disposition)
        .unwrap_or_else(|| {
            // fallback: extract from URL
            let parsed = Url::parse(url).ok();
            parsed
                .as_ref()
                .and_then(|u| {
                    u.path_segments()
                        .and_then(|mut segments| segments.next_back())
                        .map(|s| percent_decode_str(s).decode_utf8_lossy().into_owned())
                })
                .and_then(|name| component(&name))
                .unwrap_or_else(|| "download.bin".to_string())
        });

    Ok(UrlInfo {
        url: url.to_string(),
        name,
        total_size,
        accept_ranges,
        content_type,
    })
}

/// Longest filename component most filesystems accept.
const MAX_COMPONENT_BYTES: usize = 255;

/// Hex characters kept from the name hash when truncating.
const HASH_HEX_CHARS: usize = 16;

/// Reduces a path-like name to its final segment and sanitizes it.
fn basename(name: &str) -> Option<String> {
    component(name.rsplit(['/', '\\']).next().unwrap_or_default())
}

/// Sanitizes one filename component. Path separators, drive colons, and other
/// characters that are unsafe in a filename are percent-encoded so distinct
/// names stay distinct without permitting path traversal.
fn component(base: &str) -> Option<String> {
    if base.is_empty() || base == "." || base == ".." {
        return None;
    }

    let (encoded, complete) = encode_component(base, MAX_COMPONENT_BYTES);
    if complete {
        return Some(encoded);
    }

    // Percent-encoding can push a long name past the filesystem's per-component
    // limit; keep the extension and a hash of the full name so truncated names
    // stay distinct.
    let hash = crate::helper::sha256_hex(base);
    let suffix = format!("~{}", &hash[..HASH_HEX_CHARS]);

    let (stem, extension) = split_extension(base);
    if !extension.is_empty() {
        let (encoded_extension, extension_fits) = encode_component(extension, MAX_COMPONENT_BYTES);
        let reserved = suffix.len() + 1 + encoded_extension.len();
        if extension_fits && reserved <= MAX_COMPONENT_BYTES {
            let (mut shortened, _) = encode_component(stem, MAX_COMPONENT_BYTES - reserved);
            shortened.push_str(&suffix);
            shortened.push('.');
            shortened.push_str(&encoded_extension);
            return Some(shortened);
        }
    }

    let (mut truncated, _) = encode_component(base, MAX_COMPONENT_BYTES - suffix.len());
    truncated.push_str(&suffix);
    Some(truncated)
}

/// Splits `base` at its final dot into the stem and extension (without the
/// dot). Names without a non-empty stem before the dot have no extension.
fn split_extension(base: &str) -> (&str, &str) {
    match base.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => (stem, extension),
        _ => (base, ""),
    }
}

/// Percent-encodes characters that are unsafe in a filename. Stops before the
/// result would exceed `budget` bytes so escapes stay whole and reports whether
/// the whole name fit.
fn encode_component(base: &str, budget: usize) -> (String, bool) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut safe = String::with_capacity(base.len().min(budget));
    for ch in base.chars() {
        let start = safe.len();
        if unsafe_char(ch) {
            let mut buf = [0u8; 4];
            for byte in ch.encode_utf8(&mut buf).bytes() {
                safe.push('%');
                safe.push(HEX[(byte >> 4) as usize] as char);
                safe.push(HEX[(byte & 0x0f) as usize] as char);
            }
        } else {
            safe.push(ch);
        }
        if safe.len() > budget {
            safe.truncate(start);
            return (safe, false);
        }
    }
    (safe, true)
}

fn unsafe_char(ch: char) -> bool {
    matches!(
        ch,
        '%' | ':' | '<' | '>' | '"' | '|' | '?' | '*' | '/' | '\\'
    ) || ch.is_control()
}

/// Reads a `Content-Disposition` value into a filename.
///
/// RFC 5987 `filename*` wins over plain `filename` because the plain parameter
/// cannot carry non-ASCII characters faithfully. Extended values are decoded
/// with their declared charset; invalid or unsupported data is treated as
/// absent so it cannot hide a usable plain filename or the URL fallback. Paths
/// are reduced to their basename, and unsafe characters (including drive colons
/// and path separators) are percent-encoded.
pub fn filename_from_content_disposition(value: &str) -> Option<String> {
    let mut plain = None;
    let mut encoded = None;

    for part in value.split(';') {
        let part = part.trim();
        if let Some(raw) = part.strip_prefix("filename*=") {
            if let Some(name) = decode_filename_ext(raw).and_then(|name| basename(&name)) {
                encoded = Some(name);
            }
        } else if let Some(raw) = part.strip_prefix("filename=") {
            let decoded = percent_decode_str(raw.trim_matches('"'))
                .decode_utf8_lossy()
                .into_owned();
            plain = basename(&decoded);
        }
    }

    encoded.or(plain)
}

fn decode_filename_ext(raw: &str) -> Option<String> {
    let raw = raw.trim_matches('"');
    let mut segments = raw.splitn(3, '\'');
    let charset = segments.next()?;
    let _language = segments.next()?;
    let value = segments.next()?;

    decode_bytes(charset, &percent_decode_strict(value)?)
}

fn percent_decode_strict(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = hex_digit(*bytes.get(index + 1)?)?;
            let low = hex_digit(*bytes.get(index + 2)?)?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }

    Some(decoded)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_bytes(charset: &str, bytes: &[u8]) -> Option<String> {
    if charset.eq_ignore_ascii_case("iso-8859-1") {
        return Some(bytes.iter().map(|&byte| char::from(byte)).collect());
    }

    let encoding = encoding_rs::Encoding::for_label(charset.as_bytes())?;
    let (decoded, had_errors) = encoding.decode_without_bom_handling(bytes);
    (!had_errors).then(|| decoded.into_owned())
}

async fn try_head_request(
    client: &Client,
    url: &str,
    headers: header::HeaderMap,
) -> Result<reqwest::Response> {
    let response = client.head(url).headers(headers).send().await?;

    // If server returns 405 Method Not Allowed, treat as failure to trigger fallback
    if response.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED {
        return Err(anyhow::anyhow!("Server returned 405 Method Not Allowed"));
    }

    Ok(response)
}

/// Strip credentials from a URL for logging: userinfo, query, and fragment are
/// removed. Non-URL values (such as local paths) are returned unchanged.
pub fn redact_url(url: &str) -> String {
    match Url::parse(url) {
        Ok(mut parsed) => {
            if !parsed.username().is_empty() {
                let _ = parsed.set_username("");
            }
            if parsed.password().is_some() {
                let _ = parsed.set_password(None);
            }
            if parsed.query().is_some() {
                parsed.set_query(Some("redacted"));
            }
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => redact_url_fallback(url),
    }
}

/// Redact every URL embedded in `text`.
pub fn redact_urls(text: &str) -> String {
    let mut redacted = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let next = ["http://", "https://"]
            .iter()
            .filter_map(|scheme| rest.find(scheme))
            .min();
        let Some(index) = next else {
            redacted.push_str(rest);
            break;
        };
        redacted.push_str(&rest[..index]);
        let tail = &rest[index..];
        let end = url_end(tail);
        redacted.push_str(&redact_url(&tail[..end]));
        rest = &tail[end..];
    }
    redacted
}

fn url_end(url: &str) -> usize {
    let authority_start = url.find("//").map_or(0, |index| index + 2);
    let ipv6_literal = url[authority_start..].starts_with('[');
    let mut closed_bracket_seen = !ipv6_literal;
    for (offset, c) in url[authority_start..].char_indices() {
        if c == ']' && !closed_bracket_seen {
            closed_bracket_seen = true;
            continue;
        }
        if c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>') {
            return authority_start + offset;
        }
    }
    url.len()
}

fn redact_url_fallback(url: &str) -> String {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return url.to_string();
    }
    match url.find(['?', '#']) {
        Some(index) => format!("{}?redacted", &url[..index]),
        None => url.to_string(),
    }
}

async fn try_get_range_request(
    client: &Client,
    url: &str,
    headers: header::HeaderMap,
) -> Result<reqwest::Response> {
    client
        .get(url)
        .headers(headers)
        .send()
        .await
        .map_err(|e| e.into())
}

pub fn is_hls_url(url: &str, content_type: &Option<String>) -> bool {
    url.ends_with(".m3u8")
        || match content_type {
            Some(ct) => {
                let ct_lower = ct.to_ascii_lowercase();
                ct_lower.contains("application/vnd.apple.mpegurl")
                    || ct_lower.contains("application/x-mpegurl")
            }
            None => false,
        }
}

pub fn is_magnet_url(url: &str) -> bool {
    url.starts_with("magnet:")
}

pub fn is_torrent_file(url: &str, content_type: &Option<String>) -> bool {
    url.to_ascii_lowercase().ends_with(".torrent")
        || match content_type {
            Some(ct) => ct.eq_ignore_ascii_case("application/x-bittorrent"),
            None => false,
        }
}

/// Whether the given string points at a `.torrent` file that exists on this machine.
pub fn is_local_torrent_file(url: &str) -> bool {
    is_torrent_file(url, &None) && std::path::Path::new(url).is_file()
}

/// Reads a torrent's name and total size without downloading its payload.
#[cfg(feature = "torrent")]
pub async fn resolve_torrent_info<'a>(
    add_torrent: librqbit::AddTorrent<'a>,
) -> Result<(String, Option<u64>)> {
    // Create a temporary directory for the session
    let temp_dir = std::env::temp_dir().join(format!("nadeko_torrent_{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir_all(&temp_dir).await?;

    // Initialize a temporary session
    let session = librqbit::Session::new_with_opts(
        temp_dir.clone(),
        librqbit::SessionOptions {
            disable_dht: true,
            disable_dht_persistence: true,
            persistence: None,
            ..Default::default()
        },
    )
    .await
    .map_err(|e| anyhow::anyhow!("Failed to create temp session: {}", e))?;

    let add_result = session
        .add_torrent(
            add_torrent,
            Some(librqbit::AddTorrentOptions {
                overwrite: true,
                list_only: true,
                ..Default::default()
            }),
        )
        .await;

    let (name, total_size, torrent_id) = match add_result {
        Ok(librqbit::AddTorrentResponse::ListOnly(response)) => {
            let info = response.info;
            let name = info
                .name
                .map(|b| String::from_utf8_lossy(&b).to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let size: u64 = if let Some(len) = info.length {
                len
            } else if let Some(files) = info.files {
                files.iter().map(|f| f.length).sum()
            } else {
                0
            };
            (name, Some(size), None)
        }
        Ok(librqbit::AddTorrentResponse::Added(id, handle))
        | Ok(librqbit::AddTorrentResponse::AlreadyManaged(id, handle)) => {
            // Wait for metadata (timeout after 30 seconds)
            let timeout_duration = std::time::Duration::from_secs(30);
            let start_time = std::time::Instant::now();

            let mut found_name = "torrent_fetching".to_string();
            let mut found_size = None;

            while start_time.elapsed() < timeout_duration {
                if let Some(metadata) = handle.metadata.load().as_ref() {
                    found_name = metadata
                        .name
                        .clone()
                        .unwrap_or_else(|| "unknown".to_string());
                    let size: u64 = if let Some(len) = metadata.info.length {
                        len
                    } else if let Some(files) = &metadata.info.files {
                        files.iter().map(|f| f.length).sum()
                    } else {
                        0
                    };
                    found_size = Some(size);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }

            // Note: For AddTorrent::from_bytes, we expect metadata to be available immediately or very quickly.
            // For magnet links, it might take time.

            (
                found_name,
                found_size,
                Some(librqbit::api::TorrentIdOrHash::Id(id)),
            )
        }
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&temp_dir).await;
            return Err(anyhow::anyhow!("Failed to query torrent info: {}", e));
        }
    };

    // Cleanup
    if let Some(id) = torrent_id {
        let _ = session.delete(id, true).await;
    }
    session.stop().await;
    let _ = tokio::fs::remove_dir_all(&temp_dir).await;

    Ok((name, total_size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_signed_url_query() {
        let redacted = redact_url("https://host/media.m4a?expire=1&sig=secret");
        assert_eq!(redacted, "https://host/media.m4a?redacted");
        assert!(!redacted.contains("secret"));
    }

    #[test]
    fn redacts_userinfo() {
        assert_eq!(redact_url("https://user:pass@host/a"), "https://host/a");
    }

    #[test]
    fn redacts_fragment() {
        assert_eq!(redact_url("https://host/a#token"), "https://host/a");
    }

    #[test]
    fn keeps_plain_paths() {
        assert_eq!(redact_url("/tmp/audio.mp3"), "/tmp/audio.mp3");
    }

    #[test]
    fn redacts_urls_embedded_in_text() {
        let redacted = redact_urls("ffprobe failed for https://host/a?token=secret: 403 Forbidden");
        assert!(redacted.contains("https://host/a?redacted"));
        assert!(!redacted.contains("secret"));
    }

    #[test]
    fn redacts_query_in_ipv6_url() {
        let redacted = redact_urls("fetching http://[::1]:8080/audio?token=secret now");
        assert_eq!(redacted, "fetching http://[::1]:8080/audio?redacted now");
        assert!(!redacted.contains("secret"));
    }

    #[test]
    fn closing_bracket_still_ends_non_ipv6_url() {
        let redacted = redact_urls("[https://host/a?token=secret]");
        assert_eq!(redacted, "[https://host/a?redacted]");
        assert!(!redacted.contains("secret"));
    }

    #[test]
    fn content_disposition_prefers_extended_filename() {
        let value = "attachment; filename=\"fallback.zip\"; filename*=UTF-8''%E6%97%A5%E6%9C%AC%E8%AA%9E.zip";
        assert_eq!(
            filename_from_content_disposition(value),
            Some("日本語.zip".to_string())
        );
    }

    #[test]
    fn content_disposition_falls_back_to_plain_filename() {
        let value = "attachment; filename=\"plain%20name.zip\"";
        assert_eq!(
            filename_from_content_disposition(value),
            Some("plain name.zip".to_string())
        );
    }

    #[test]
    fn content_disposition_handles_language_tag() {
        let value = "attachment; filename*=utf-8'en'%E6%97%A5%E6%9C%AC%E8%AA%9E.zip";
        assert_eq!(
            filename_from_content_disposition(value),
            Some("日本語.zip".to_string())
        );
    }

    #[test]
    fn content_disposition_decodes_iso_8859_1() {
        let value = "attachment; filename=\"fallback.zip\"; filename*=ISO-8859-1''caf%E9.zip";
        assert_eq!(
            filename_from_content_disposition(value),
            Some("café.zip".to_string())
        );
    }

    #[test]
    fn content_disposition_decodes_other_declared_charsets() {
        let value = "attachment; filename*=windows-1252''caf%E9.zip";
        assert_eq!(
            filename_from_content_disposition(value),
            Some("café.zip".to_string())
        );
    }

    #[test]
    fn content_disposition_falls_back_for_unsupported_charset() {
        let value = "attachment; filename=\"fallback.zip\"; filename*=x-unknown''%FF.zip";
        assert_eq!(
            filename_from_content_disposition(value),
            Some("fallback.zip".to_string())
        );
    }

    #[test]
    fn content_disposition_falls_back_for_invalid_encoded_bytes() {
        let value = "attachment; filename=\"fallback.zip\"; filename*=UTF-8''%FF.zip";
        assert_eq!(
            filename_from_content_disposition(value),
            Some("fallback.zip".to_string())
        );
    }

    #[test]
    fn content_disposition_falls_back_for_invalid_percent_escape() {
        let value = "attachment; filename=\"fallback.zip\"; filename*=UTF-8''bad%2.zip";
        assert_eq!(
            filename_from_content_disposition(value),
            Some("fallback.zip".to_string())
        );
    }

    #[test]
    fn content_disposition_invalid_extended_without_plain_is_none() {
        for value in [
            "attachment; filename*=UTF-8''%FF.zip",
            "attachment; filename*=x-unknown''name.zip",
            "attachment; filename*=UTF-8''bad%2.zip",
            "attachment; filename*=UTF-8%27%27name.zip",
        ] {
            assert_eq!(filename_from_content_disposition(value), None, "{value:?}");
        }
    }

    #[test]
    fn content_disposition_ignores_unrelated_parameters() {
        let value = "inline; size=12; filename=\"a.mkv\"; creation-date=now";
        assert_eq!(
            filename_from_content_disposition(value),
            Some("a.mkv".to_string())
        );
    }

    #[test]
    fn content_disposition_ignores_empty_extended_filename() {
        let value = "attachment; filename=\"a.mkv\"; filename*=UTF-8''";
        assert_eq!(
            filename_from_content_disposition(value),
            Some("a.mkv".to_string())
        );
    }

    #[test]
    fn content_disposition_with_only_empty_extended_filename_is_none() {
        assert_eq!(
            filename_from_content_disposition("attachment; filename*=UTF-8''"),
            None
        );
    }

    #[test]
    fn content_disposition_without_filename_is_none() {
        assert_eq!(filename_from_content_disposition("inline"), None);
    }

    #[test]
    fn content_disposition_uses_the_basename() {
        for (value, expected) in [
            ("attachment; filename=\"../escape.txt\"", "escape.txt"),
            ("attachment; filename=\"/etc/x/a.zip\"", "a.zip"),
            ("attachment; filename=\"nested/file.txt\"", "file.txt"),
            ("attachment; filename=\"..\\escape.txt\"", "escape.txt"),
            ("attachment; filename*=UTF-8''..%2Fescape.txt", "escape.txt"),
            (
                "attachment; filename=\"safe.txt\"; filename*=UTF-8''../other/escape.txt",
                "escape.txt",
            ),
        ] {
            assert_eq!(
                filename_from_content_disposition(value),
                Some(expected.to_string()),
                "{value:?}"
            );
        }
    }

    #[test]
    fn content_disposition_rejects_empty_and_dot_names() {
        for value in [
            "attachment; filename=\"\"",
            "attachment; filename=\".\"",
            "attachment; filename=\"..\"",
            "attachment; filename=\"../\"",
            "attachment; filename=\"/etc/x/\"",
        ] {
            assert_eq!(filename_from_content_disposition(value), None, "{value:?}");
        }
    }

    #[test]
    fn content_disposition_encodes_windows_drive_prefixes() {
        for value in [
            "attachment; filename=\"C:victim.txt\"",
            "attachment; filename*=UTF-8''C%3Avictim.txt",
            "attachment; filename*=UTF-8''..%2FC%3Avictim.txt",
        ] {
            assert_eq!(
                filename_from_content_disposition(value),
                Some("C%3Avictim.txt".to_string()),
                "{value:?}"
            );
        }
    }

    #[test]
    fn url_segments_keep_separators_and_drive_colons_distinct() {
        assert_eq!(
            component("alice/report.pdf"),
            Some("alice%2Freport.pdf".to_string())
        );
        assert_eq!(
            component("bob/report.pdf"),
            Some("bob%2Freport.pdf".to_string())
        );
        assert_ne!(component("alice/report.pdf"), component("bob/report.pdf"));

        assert_eq!(
            component("alice%2Freport.pdf"),
            Some("alice%252Freport.pdf".to_string())
        );
        assert_ne!(
            component("alice/report.pdf"),
            component("alice%2Freport.pdf")
        );

        assert_eq!(component("a:one.pdf"), Some("a%3Aone.pdf".to_string()));
        assert_eq!(component("b:two.pdf"), Some("b%3Atwo.pdf".to_string()));
        assert_ne!(component("a:one.pdf"), component("b:two.pdf"));

        assert_eq!(
            component("../etc/passwd"),
            Some("..%2Fetc%2Fpasswd".to_string())
        );
        assert_eq!(component(".."), None);
        assert_eq!(component("."), None);
        assert_eq!(component(""), None);
    }

    #[test]
    fn content_disposition_encodes_unsafe_names_distinctly() {
        for (value, expected) in [
            (
                "attachment; filename=\"report.txt:stream\"",
                "report.txt%3Astream",
            ),
            (
                "attachment; filename*=UTF-8''bad%0Aname.txt",
                "bad%0Aname.txt",
            ),
            ("attachment; filename=\"ab%253Ac.zip\"", "ab%253Ac.zip"),
            ("attachment; filename=\"what?.zip\"", "what%3F.zip"),
            (
                "attachment; filename=\"a|b*c<d>e.zip\"",
                "a%7Cb%2Ac%3Cd%3Ee.zip",
            ),
            ("attachment; filename*=UTF-8''a%22b.zip", "a%22b.zip"),
            ("attachment; filename=\"a\0b.zip\"", "a%00b.zip"),
        ] {
            assert_eq!(
                filename_from_content_disposition(value),
                Some(expected.to_string()),
                "{value:?}"
            );
        }

        let extended = filename_from_content_disposition("attachment; filename*=UTF-8''ab%3Ac.zip");
        let literal =
            filename_from_content_disposition("attachment; filename*=UTF-8''ab%253Ac.zip");
        assert_eq!(extended, Some("ab%3Ac.zip".to_string()));
        assert_eq!(literal, Some("ab%253Ac.zip".to_string()));
        assert_ne!(extended, literal);
    }

    #[test]
    fn content_disposition_keeps_names_within_the_component_limit() {
        let exact = "b".repeat(255);
        assert_eq!(
            filename_from_content_disposition(&format!("attachment; filename=\"{exact}\"")),
            Some(exact)
        );

        let long = format!("attachment; filename=\"{}.zip\"", "a".repeat(300));
        let name = filename_from_content_disposition(&long).expect("truncated name");
        assert_eq!(name.len(), 255);
        let (body, extension) = name.rsplit_once('.').expect("extension");
        assert_eq!(extension, "zip");
        let (prefix, hash) = body.rsplit_once('~').expect("hash suffix");
        assert_eq!(prefix, "a".repeat(234));
        assert_eq!(hash.len(), 16);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));

        let longer = format!("attachment; filename=\"{}.zip\"", "a".repeat(301));
        let other = filename_from_content_disposition(&longer).expect("other truncated name");
        assert_eq!(other.len(), 255);
        assert!(other.ends_with(".zip"));
        assert_ne!(name, other);
    }

    #[test]
    fn content_disposition_keeps_the_encoded_extension_when_truncating() {
        let value = format!("attachment; filename=\"{}.t?x\"", "a".repeat(300));
        let name = filename_from_content_disposition(&value).expect("truncated name");
        assert_eq!(name.len(), 255);
        assert!(name.ends_with(".t%3Fx"));
        let body = name.strip_suffix(".t%3Fx").expect("extension");
        let (prefix, hash) = body.rsplit_once('~').expect("hash suffix");
        assert_eq!(prefix, "a".repeat(232));
        assert_eq!(hash.len(), 16);
    }

    #[test]
    fn content_disposition_truncates_encoded_names_on_escape_boundaries() {
        let value = format!("attachment; filename=\"{}\"", ":".repeat(300));
        let name = filename_from_content_disposition(&value).expect("truncated name");
        assert!(name.len() <= 255);
        let (prefix, hash) = name.rsplit_once('~').expect("hash suffix");
        assert_eq!(hash.len(), 16);
        assert_eq!(prefix.len() % 3, 0);
        assert!(prefix.chars().all(|c| c == '%' || c.is_ascii_hexdigit()));
    }

    #[test]
    fn content_disposition_keeps_plain_fallback_when_extended_is_unsafe() {
        let value = "attachment; filename=\"safe.txt\"; filename*=UTF-8''bad%2.zip";
        assert_eq!(
            filename_from_content_disposition(value),
            Some("safe.txt".to_string())
        );
    }
}
