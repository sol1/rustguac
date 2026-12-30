use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

include!(concat!(env!("OUT_DIR"), "/docs-rendered.rs"));

/// Maximum size of a single locale JSON file (4 MiB).
const MAX_LOCALE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum size of a single localized Markdown documentation file (2 MiB).
const MAX_DOC_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Allowed CLDR plural category keys inside plural translation objects.
const VALID_PLURAL_KEYS: &[&str] = &["zero", "one", "two", "few", "many", "other"];

/// Text direction for a locale pack.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TextDir {
    #[default]
    Ltr,
    Rtl,
}

/// A single translation value: either a plain string or CLDR plural forms.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum LocaleString {
    Simple(String),
    Plural(BTreeMap<String, String>),
}

/// Public locale metadata advertised on `GET /api/auth/status`.
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct LocaleMeta {
    pub code: String,
    pub name: String,
    pub english_name: String,
    pub dir: TextDir,
    /// 8-hex SHA-256 of the canonical catalog JSON, or empty for built-in `en`.
    pub hash: String,
}

/// A rendered localized documentation article.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalizedDoc {
    pub title: String,
    pub html: String,
    pub outdated: bool,
}

/// Documentation section payload returned by `GET /api/docs`.
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct DocSection {
    pub slug: String,
    pub title: String,
    pub html: String,
    pub lang: String,
    pub outdated: bool,
}

/// A loaded locale definition with metadata, canonical JSON payload, and optional docs.
#[derive(Debug, Clone)]
pub struct LocaleEntry {
    pub meta: LocaleMeta,
    pub catalog_json: String,
    pub docs: HashMap<String, LocalizedDoc>,
}

/// Cached catalog JSON and content hash for a single registered locale.
#[derive(Clone)]
pub struct LocaleCatalogEntry {
    pub hash: String,
    pub json: String,
}

/// Loaded i18n configuration, locale catalogs, and pre-rendered localized docs.
#[derive(Clone)]
pub struct I18nData {
    pub default_locale: String,
    pub detect_browser: bool,
    pub locales: Vec<LocaleMeta>,
    pub catalogs: Arc<HashMap<String, LocaleCatalogEntry>>,
    pub docs: Arc<HashMap<String, HashMap<String, LocalizedDoc>>>,
}

impl I18nData {
    /// Load locales from `<static_path>/locales/` and optional `[i18n].locales_dir`.
    pub fn from_config(i18n_cfg: Option<&crate::config::I18nConfig>, static_path: &Path) -> Self {
        let cfg = i18n_cfg.cloned().unwrap_or_default();
        let entries = load_locales(static_path, cfg.locales_dir.as_deref());
        let default_locale = resolve_default_locale(cfg.default_locale.as_deref(), &entries);
        let mut locales = Vec::with_capacity(entries.len());
        let mut catalogs = HashMap::with_capacity(entries.len());
        let mut docs = HashMap::new();
        for entry in entries {
            if !entry.docs.is_empty() {
                docs.insert(entry.meta.code.clone(), entry.docs);
            }
            catalogs.insert(
                entry.meta.code.clone(),
                LocaleCatalogEntry {
                    hash: entry.meta.hash.clone(),
                    json: entry.catalog_json,
                },
            );
            locales.push(entry.meta);
        }
        Self {
            default_locale,
            detect_browser: cfg.detect_browser,
            locales,
            catalogs: Arc::new(catalogs),
            docs: Arc::new(docs),
        }
    }

    /// Look up a preloaded catalog JSON by validated locale code.
    ///
    /// Returns `(json, immutable)` where `immutable` is true only when `version`
    /// matches a non-empty startup hash.
    pub fn lookup_catalog(&self, code: &str, version: Option<&str>) -> Option<(&str, bool)> {
        if !is_valid_locale_code(code) {
            return None;
        }
        let entry = self.catalogs.get(code)?;
        let immutable = version.is_some_and(|v| !entry.hash.is_empty() && v == entry.hash);
        Some((entry.json.as_str(), immutable))
    }

    /// Return documentation sections in canonical order for `lang`, falling back
    /// per article to embedded English (`outdated: false`).
    pub fn render_docs(&self, lang: Option<&str>) -> Vec<DocSection> {
        let active = lang
            .filter(|code| is_valid_locale_code(code))
            .and_then(|code| self.docs.get(code).map(|map| (code, map)));

        DOCS.iter()
            .map(|(slug, en_title, en_html, _)| {
                if let Some((code, loc_docs)) = active {
                    if let Some(loc) = loc_docs.get(*slug) {
                        return DocSection {
                            slug: (*slug).to_string(),
                            title: loc.title.clone(),
                            html: loc.html.clone(),
                            lang: code.to_string(),
                            outdated: loc.outdated,
                        };
                    }
                }
                DocSection {
                    slug: (*slug).to_string(),
                    title: (*en_title).to_string(),
                    html: (*en_html).to_string(),
                    lang: "en".to_string(),
                    outdated: false,
                }
            })
            .collect()
    }
}

/// Resolve the configured default locale against the loaded locale list.
///
/// Falls back to `"en"` (logging a warning when an explicit value cannot be used).
fn resolve_default_locale(default_locale: Option<&str>, locales: &[LocaleEntry]) -> String {
    let Some(raw) = default_locale else {
        return "en".to_string();
    };
    if raw.is_empty() {
        return "en".to_string();
    }
    if !is_valid_locale_code(raw) {
        tracing::warn!(
            locale = %raw,
            "invalid [i18n].default_locale; falling back to \"en\""
        );
        return "en".to_string();
    }
    if locales.iter().any(|entry| entry.meta.code == raw) {
        raw.to_string()
    } else {
        tracing::warn!(
            locale = %raw,
            "configured [i18n].default_locale is not installed; falling back to \"en\""
        );
        "en".to_string()
    }
}

#[derive(Debug, Deserialize)]
struct RawLocaleFile {
    #[serde(rename = "_meta", default)]
    meta: Option<RawLocaleMeta>,
    strings: BTreeMap<String, LocaleString>,
}

#[derive(Debug, Deserialize, Default)]
struct RawLocaleMeta {
    code: Option<String>,
    name: Option<String>,
    english_name: Option<String>,
    #[serde(default)]
    dir: TextDir,
}

#[derive(Debug, Serialize)]
struct WireLocaleMeta<'a> {
    code: &'a str,
    name: &'a str,
    english_name: &'a str,
    dir: TextDir,
}

#[derive(Debug, Serialize)]
struct WireLocaleCatalog<'a> {
    #[serde(rename = "_meta")]
    meta: WireLocaleMeta<'a>,
    strings: &'a BTreeMap<String, LocaleString>,
}

/// Strict BCP-47 subset validator: `^[a-z]{2,3}(-[a-zA-Z0-9]{2,8})*$`, max 32 chars.
pub fn is_valid_locale_code(code: &str) -> bool {
    if code.is_empty() || code.len() > 32 || !code.is_ascii() {
        return false;
    }
    let mut parts = code.split('-');
    let Some(primary) = parts.next() else {
        return false;
    };
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    parts.all(|part| {
        (2..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

fn validate_label(raw: Option<String>, fallback: &str) -> Result<String, &'static str> {
    match raw {
        None => Ok(fallback.to_string()),
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err("label must not be empty");
            }
            if trimmed.chars().any(char::is_control) {
                return Err("label must not contain control characters");
            }
            Ok(trimmed.to_string())
        }
    }
}

/// Parse optional leading YAML front matter containing `source_sha256`.
///
/// Returns `(normalized_64_hex_hash, body_after_front_matter)`.
/// Read a UTF-8 file of at most `max` bytes: `Ok(None)` when it is larger.
fn read_capped(path: &Path, max: u64) -> std::io::Result<Option<String>> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path)?
        .take(max + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Ok(None);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn parse_doc_front_matter(input: &str) -> (Option<String>, &str) {
    // An editor may save a BOM or leave spaces after a `---` line.
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let (first, rest) = input.split_once('\n').unwrap_or((input, ""));
    if first.trim_end() != "---" {
        return (None, input);
    }

    let mut pos = 0;
    let mut closing = None;
    for chunk in rest.split_inclusive('\n') {
        if chunk.trim_end() == "---" {
            closing = Some((pos, pos + chunk.len()));
            break;
        }
        pos += chunk.len();
    }
    let Some((fm_end, body_start)) = closing else {
        return (None, input);
    };

    let fm = &rest[..fm_end];
    let mut hash = None;
    for line in fm.lines() {
        if let Some((key, raw_val)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case("source_sha256") {
                let mut val = raw_val.trim();
                if ((val.starts_with('"') && val.ends_with('"'))
                    || (val.starts_with('\'') && val.ends_with('\'')))
                    && val.len() >= 2
                {
                    val = &val[1..val.len() - 1];
                }
                if val.len() == 64 && val.bytes().all(|b| b.is_ascii_hexdigit()) {
                    hash = Some(val.to_ascii_lowercase());
                }
                break;
            }
        }
    }

    (hash, &rest[body_start..])
}

/// `<a id="name">` with a name of lowercase letters, digits and `-` only.
fn is_bare_anchor(html: &str) -> bool {
    html.strip_prefix("<a id=\"")
        .and_then(|r| r.strip_suffix("\">"))
        .is_some_and(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Allow relative paths, anchors, `http://`, `https://`, and `mailto:` URLs only.
fn is_safe_doc_url(url: &str) -> bool {
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") {
        return false;
    }
    if trimmed.starts_with('#')
        || trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
    {
        return true;
    }
    let colon = trimmed.find(':');
    let first_delim = trimmed.find(['/', '?', '#']);
    match (colon, first_delim) {
        (None, _) => true,
        (Some(c), Some(d)) if c > d => true,
        _ => {
            let lower = trimmed.to_ascii_lowercase();
            lower.starts_with("http://")
                || lower.starts_with("https://")
                || lower.starts_with("mailto:")
        }
    }
}

/// Render Markdown to HTML while dropping raw HTML events and unsafe link/image URLs.
/// Headings take `english_anchors` by position (see src/doc_anchors.rs), so
/// links written against the English doc land on the same section.
fn render_safe_markdown(
    md: &str,
    fallback_slug: &str,
    english_anchors: Option<&[String]>,
) -> (String, String) {
    use pulldown_cmark::{html, Event, Options, Parser, Tag, TagEnd};

    let title = md
        .lines()
        .find(|l| l.starts_with("# "))
        .map(|l| l.trim_start_matches("# ").trim())
        .filter(|t| !t.is_empty())
        .unwrap_or(fallback_slug)
        .to_string();

    let opts = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let parser = Parser::new_ext(md, opts);
    let mut blocked_stack: Vec<bool> = Vec::new();
    // A bare link target, `<a id="time-zone"></a>`, is the one piece of raw
    // HTML kept (the English docs use it for a section without a heading).
    let mut open_anchor = false;
    let filtered = parser.filter_map(|event| match event {
        Event::InlineHtml(ref h) if is_bare_anchor(h) => {
            open_anchor = true;
            Some(event)
        }
        Event::InlineHtml(ref h) if open_anchor && h.as_ref() == "</a>" => {
            open_anchor = false;
            Some(event)
        }
        Event::Html(_) | Event::InlineHtml(_) => None,
        Event::Start(Tag::Link { ref dest_url, .. })
        | Event::Start(Tag::Image { ref dest_url, .. }) => {
            let blocked = !is_safe_doc_url(dest_url.as_ref());
            blocked_stack.push(blocked);
            if blocked {
                None
            } else {
                Some(event)
            }
        }
        Event::End(TagEnd::Link) | Event::End(TagEnd::Image) => {
            if blocked_stack.pop().unwrap_or(false) {
                None
            } else {
                Some(event)
            }
        }
        other => Some(other),
    });

    let (events, _) = crate::doc_anchors::with_heading_ids(filtered.collect(), english_anchors);
    let mut html_output = String::new();
    html::push_html(&mut html_output, events.into_iter());
    (title, html_output)
}

fn load_locale_docs(lang_dir: &Path, code: &str) -> HashMap<String, LocalizedDoc> {
    let mut out = HashMap::new();
    let docs_dir = lang_dir.join("docs");
    if !docs_dir.is_dir() {
        return out;
    }
    let canon_docs_dir = match std::fs::canonicalize(&docs_dir) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(locale = %code, path = %docs_dir.display(), error = %e, "skipping locale docs: canonicalize failed");
            return out;
        }
    };

    for (slug, _, en_html, en_sha256) in DOCS {
        let candidate = docs_dir.join(format!("{slug}.md"));
        if !candidate.exists() {
            continue;
        }
        let canon_file = match std::fs::canonicalize(&candidate) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(locale = %code, slug = %slug, path = %candidate.display(), error = %e, "skipping localized doc: canonicalize failed");
                continue;
            }
        };
        if !canon_file.starts_with(&canon_docs_dir) {
            tracing::warn!(locale = %code, slug = %slug, path = %candidate.display(), "skipping localized doc: symlink escapes docs directory");
            continue;
        }
        let meta = match std::fs::metadata(&canon_file) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(locale = %code, slug = %slug, path = %canon_file.display(), error = %e, "skipping localized doc: stat failed");
                continue;
            }
        };
        if !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_DOC_FILE_BYTES {
            tracing::warn!(
                locale = %code,
                slug = %slug,
                bytes = meta.len(),
                max_bytes = MAX_DOC_FILE_BYTES,
                "skipping localized doc: file exceeds maximum allowed size"
            );
            continue;
        }
        // The size check above can race a file growing; reading through
        // take() holds the limit whatever happens in between.
        let raw = match read_capped(&canon_file, MAX_DOC_FILE_BYTES) {
            Ok(Some(s)) => s,
            Ok(None) => {
                tracing::warn!(locale = %code, slug = %slug, max_bytes = MAX_DOC_FILE_BYTES, "skipping localized doc: file exceeds maximum allowed size");
                continue;
            }
            Err(e) => {
                tracing::warn!(locale = %code, slug = %slug, path = %canon_file.display(), error = %e, "skipping localized doc: read failed");
                continue;
            }
        };
        let (front_hash, body) = parse_doc_front_matter(&raw);
        let outdated = !front_hash
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(en_sha256));
        let english = crate::doc_anchors::anchors_in_html(en_html);
        let (title, html) = render_safe_markdown(body, slug, Some(&english));
        out.insert(
            (*slug).to_string(),
            LocalizedDoc {
                title,
                html,
                outdated,
            },
        );
    }

    out
}

fn load_locale_file(expected_code: &str, path: &Path) -> Option<LocaleEntry> {
    use sha2::{Digest, Sha256};

    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), error = %e, "skipping locale: stat failed");
            return None;
        }
    };
    if !meta.is_file() {
        return None;
    }
    if meta.len() > MAX_LOCALE_FILE_BYTES {
        tracing::warn!(
            locale = %expected_code,
            path = %path.display(),
            bytes = meta.len(),
            max_bytes = MAX_LOCALE_FILE_BYTES,
            "skipping locale: file exceeds maximum allowed size"
        );
        return None;
    }
    let data = match std::fs::read_to_string(path) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), error = %e, "skipping locale: read failed");
            return None;
        }
    };
    let raw: RawLocaleFile = match serde_json::from_str(&data) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), error = %e, "skipping locale: invalid JSON");
            return None;
        }
    };
    let raw_meta = raw.meta.unwrap_or_default();
    if let Some(ref declared_code) = raw_meta.code {
        if declared_code != expected_code {
            tracing::warn!(
                locale = %expected_code,
                declared = %declared_code,
                path = %path.display(),
                "skipping locale: _meta.code does not match filename or directory name"
            );
            return None;
        }
    }
    let name = match validate_label(raw_meta.name, expected_code) {
        Ok(n) => n,
        Err(reason) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), reason, "skipping locale: invalid _meta.name");
            return None;
        }
    };
    let english_name = match validate_label(raw_meta.english_name, &name) {
        Ok(n) => n,
        Err(reason) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), reason, "skipping locale: invalid _meta.english_name");
            return None;
        }
    };
    for (key, value) in &raw.strings {
        if let LocaleString::Plural(forms) = value {
            if forms.is_empty() || !forms.contains_key("other") {
                tracing::warn!(
                    locale = %expected_code,
                    key = %key,
                    path = %path.display(),
                    "skipping locale: plural entry must include \"other\""
                );
                return None;
            }
            if let Some(bad_key) = forms
                .keys()
                .find(|k| !VALID_PLURAL_KEYS.contains(&k.as_str()))
            {
                tracing::warn!(
                    locale = %expected_code,
                    key = %key,
                    form = %bad_key,
                    path = %path.display(),
                    "skipping locale: unknown CLDR plural category"
                );
                return None;
            }
        }
    }

    let wire = WireLocaleCatalog {
        meta: WireLocaleMeta {
            code: expected_code,
            name: &name,
            english_name: &english_name,
            dir: raw_meta.dir,
        },
        strings: &raw.strings,
    };
    let catalog_json = match serde_json::to_string(&wire) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), error = %e, "skipping locale: serialization failed");
            return None;
        }
    };
    let hash = hex::encode(Sha256::digest(catalog_json.as_bytes()))[..8].to_string();

    Some(LocaleEntry {
        meta: LocaleMeta {
            code: expected_code.to_string(),
            name,
            english_name,
            dir: raw_meta.dir,
            hash,
        },
        catalog_json,
        docs: HashMap::new(),
    })
}

fn upsert_locale(
    locales: &mut Vec<LocaleEntry>,
    index: &mut HashMap<String, usize>,
    mut entry: LocaleEntry,
) {
    match index.get(&entry.meta.code) {
        Some(&i) => {
            // Preserve lower-precedence translated docs when overridden by a flat file or partial pack.
            let mut merged_docs = std::mem::take(&mut locales[i].docs);
            merged_docs.extend(entry.docs);
            entry.docs = merged_docs;
            locales[i] = entry;
        }
        None => {
            index.insert(entry.meta.code.clone(), locales.len());
            locales.push(entry);
        }
    }
}

fn scan_locales_dir(
    dir: &Path,
    locales: &mut Vec<LocaleEntry>,
    index: &mut HashMap<String, usize>,
    skip_en: bool,
) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            tracing::warn!(path = %dir.display(), error = %e, "skipping locales directory: read_dir failed");
            return;
        }
    };

    let mut flat_files: Vec<(String, PathBuf)> = Vec::new();
    let mut pack_dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut doc_only_dirs: Vec<(String, PathBuf)> = Vec::new();

    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        let file_name = match path.file_name().and_then(|s| s.to_str()) {
            Some(s) if !s.is_empty() => s,
            _ => continue,
        };
        if path.is_file() {
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    flat_files.push((stem.to_string(), path));
                }
            }
        } else if path.is_dir() {
            let manifest = path.join("locale.json");
            if manifest.is_file() {
                pack_dirs.push((file_name.to_string(), manifest));
            } else if path.join("docs").is_dir() {
                doc_only_dirs.push((file_name.to_string(), path));
            }
        }
    }

    flat_files.sort_by(|a, b| a.0.cmp(&b.0));
    pack_dirs.sort_by(|a, b| a.0.cmp(&b.0));
    doc_only_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    // Flat `<lang>.json` files load first; `<lang>/locale.json` packs override them.
    for (code, path) in flat_files.into_iter().chain(pack_dirs) {
        if skip_en && code == "en" {
            continue;
        }
        if !is_valid_locale_code(&code) {
            tracing::warn!(
                locale = %code,
                path = %path.display(),
                "skipping locale: code must match ^[a-z]{{2,3}}(-[a-zA-Z0-9]{{2,8}})*$ (max 32 chars)"
            );
            continue;
        }
        if let Some(mut loaded) = load_locale_file(&code, &path) {
            if path.file_name().and_then(|s| s.to_str()) == Some("locale.json") {
                if let Some(lang_dir) = path.parent() {
                    loaded.docs = load_locale_docs(lang_dir, &code);
                }
            }
            upsert_locale(locales, index, loaded);
        }
    }

    // Attach `<lang>/docs/*.md` directories to already-registered locales (e.g. flat packs).
    for (code, lang_dir) in doc_only_dirs {
        if skip_en && code == "en" {
            continue;
        }
        if !is_valid_locale_code(&code) {
            tracing::warn!(
                locale = %code,
                path = %lang_dir.display(),
                "skipping locale docs: invalid locale code"
            );
            continue;
        }
        let Some(&i) = index.get(&code) else {
            tracing::warn!(
                locale = %code,
                path = %lang_dir.display(),
                "skipping locale docs: locale is not registered"
            );
            continue;
        };
        let docs = load_locale_docs(&lang_dir, &code);
        locales[i].docs.extend(docs);
    }
}

/// Discover locale packs from `<static_path>/locales/` and optional `[i18n].locales_dir`.
///
/// Precedence (lowest to highest):
/// 1. Built-in `"en"` (empty catalog, `hash = ""`)
/// 2. `<static_path>/locales/*.json`
/// 3. `<static_path>/locales/<lang>/locale.json`
/// 4. `<locales_dir>/*.json`
/// 5. `<locales_dir>/<lang>/locale.json`
///
/// The shipped `<static_path>/locales/en.json` is the translators' copy of
/// the English already in the pages, so it is not loaded: English pages make
/// no catalog request. An `en` pack in `locales_dir` still loads, to change
/// the English wording locally.
pub fn load_locales(static_path: &Path, locales_dir: Option<&Path>) -> Vec<LocaleEntry> {
    let empty_strings: BTreeMap<String, LocaleString> = BTreeMap::new();
    let en_json = serde_json::to_string(&WireLocaleCatalog {
        meta: WireLocaleMeta {
            code: "en",
            name: "English",
            english_name: "English",
            dir: TextDir::Ltr,
        },
        strings: &empty_strings,
    })
    .expect("built-in en locale serialization cannot fail");

    let mut locales = vec![LocaleEntry {
        meta: LocaleMeta {
            code: "en".to_string(),
            name: "English".to_string(),
            english_name: "English".to_string(),
            dir: TextDir::Ltr,
            hash: String::new(),
        },
        catalog_json: en_json,
        docs: HashMap::new(),
    }];
    let mut index = HashMap::new();
    index.insert("en".to_string(), 0usize);

    scan_locales_dir(&static_path.join("locales"), &mut locales, &mut index, true);

    if let Some(ext_dir) = locales_dir {
        if !ext_dir.exists() {
            tracing::warn!(
                path = %ext_dir.display(),
                "configured [i18n].locales_dir does not exist"
            );
        } else {
            scan_locales_dir(ext_dir, &mut locales, &mut index, false);
        }
    }

    locales
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::config::I18nConfig;

    fn temp_test_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rustguac-i18n-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn is_valid_locale_code_rules() {
        for valid in [
            "en",
            "ru",
            "pt-BR",
            "zh-Hans",
            "zh-Hans-CN",
            "fil",
            "sr-Latn-RS",
            "ar",
        ] {
            assert!(is_valid_locale_code(valid), "expected valid: {valid}");
        }
        for invalid in [
            "",
            "a",
            "abcd",
            "EN",
            "en-",
            "en--US",
            "en-x",
            "en.US",
            "../ru",
            "ru/foo",
            "ru\\bar",
            "en-123456789",
            "ру",
        ] {
            assert!(
                !is_valid_locale_code(invalid),
                "expected invalid: {invalid}"
            );
        }
        assert!(!is_valid_locale_code(&format!("en-{}", "a".repeat(30))));
    }

    #[test]
    fn load_locales_returns_builtin_en_when_absent() {
        let tmp = temp_test_dir("empty");
        let locales = load_locales(&tmp, None);
        assert_eq!(locales.len(), 1);
        assert_eq!(locales[0].meta.code, "en");
        assert_eq!(locales[0].meta.name, "English");
        assert_eq!(locales[0].meta.dir, TextDir::Ltr);
        assert_eq!(locales[0].meta.hash, "");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&locales[0].catalog_json).unwrap()["strings"],
            serde_json::json!({})
        );
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn load_locales_ignores_the_shipped_english_reference() {
        let static_dir = temp_test_dir("en-ref");
        let static_locales = static_dir.join("locales");
        std::fs::create_dir_all(static_locales.join("en")).unwrap();
        let reference = r#"{"_meta":{"code":"en","name":"English"},"strings":{"k":"v"}}"#;
        std::fs::write(static_locales.join("en.json"), reference).unwrap();
        std::fs::write(static_locales.join("en/locale.json"), reference).unwrap();

        let locales = load_locales(&static_dir, None);
        assert_eq!(locales.len(), 1);
        assert_eq!(locales[0].meta.code, "en");
        assert_eq!(locales[0].meta.hash, "");

        std::fs::remove_dir_all(&static_dir).ok();
    }

    #[test]
    fn load_locales_enforces_five_level_precedence() {
        let static_dir = temp_test_dir("prec-static");
        let ext_dir = temp_test_dir("prec-ext");
        let static_locales = static_dir.join("locales");
        std::fs::create_dir_all(static_locales.join("ru")).unwrap();
        std::fs::create_dir_all(ext_dir.join("ru")).unwrap();

        // 1. Flat shipped file
        std::fs::write(
            static_locales.join("ru.json"),
            r#"{"_meta":{"code":"ru","name":"StaticFlat"},"strings":{"k":"static-flat"}}"#,
        )
        .unwrap();
        let l1 = load_locales(&static_dir, None);
        assert_eq!(l1[1].meta.name, "StaticFlat");

        // 2. Directory shipped pack overrides flat shipped file
        std::fs::write(
            static_locales.join("ru/locale.json"),
            r#"{"_meta":{"code":"ru","name":"StaticDir"},"strings":{"k":"static-dir"}}"#,
        )
        .unwrap();
        let l2 = load_locales(&static_dir, None);
        assert_eq!(l2[1].meta.name, "StaticDir");

        // 3. External flat overrides shipped dir pack
        std::fs::write(
            ext_dir.join("ru.json"),
            r#"{"_meta":{"code":"ru","name":"ExtFlat"},"strings":{"k":"ext-flat"}}"#,
        )
        .unwrap();
        let l3 = load_locales(&static_dir, Some(&ext_dir));
        assert_eq!(l3[1].meta.name, "ExtFlat");

        // 4. External dir pack overrides external flat
        std::fs::write(
            ext_dir.join("ru/locale.json"),
            r#"{"_meta":{"code":"ru","name":"ExtDir"},"strings":{"k":"ext-dir"}}"#,
        )
        .unwrap();
        // 5. External flat can also override built-in en (keeping index 0)
        std::fs::write(
            ext_dir.join("en.json"),
            r#"{"_meta":{"code":"en","name":"English (Custom)"},"strings":{"hello":"Hi"}}"#,
        )
        .unwrap();
        let l4 = load_locales(&static_dir, Some(&ext_dir));
        assert_eq!(l4[0].meta.code, "en");
        assert_eq!(l4[0].meta.name, "English (Custom)");
        assert_eq!(l4[0].meta.hash.len(), 8);
        assert_eq!(l4[1].meta.code, "ru");
        assert_eq!(l4[1].meta.name, "ExtDir");
        assert!(l4[1].catalog_json.contains("ext-dir"));

        std::fs::remove_dir_all(&static_dir).ok();
        std::fs::remove_dir_all(&ext_dir).ok();
    }

    #[test]
    fn load_locales_skips_invalid_entries_and_keeps_valid() {
        let tmp = temp_test_dir("invalid");
        let dir = tmp.join("locales");
        std::fs::create_dir_all(&dir).unwrap();

        // Valid RTL locale with plural forms
        std::fs::write(
            dir.join("ar.json"),
            r#"{"_meta":{"code":"ar","name":"العربية","english_name":"Arabic","dir":"rtl"},"strings":{"n":{"one":"{count} واحد","other":"{count} آخر"}}}"#,
        )
        .unwrap();
        // Invalid code
        std::fs::write(dir.join("en.US.json"), r#"{"strings":{"a":"b"}}"#).unwrap();
        // _meta.code mismatch
        std::fs::write(
            dir.join("fr.json"),
            r#"{"_meta":{"code":"de"},"strings":{"a":"b"}}"#,
        )
        .unwrap();
        // Malformed JSON
        std::fs::write(dir.join("es.json"), r#"{not json"#).unwrap();
        // Invalid dir value
        std::fs::write(
            dir.join("it.json"),
            r#"{"_meta":{"dir":"diagonal"},"strings":{"a":"b"}}"#,
        )
        .unwrap();
        // Plural missing "other"
        std::fs::write(
            dir.join("pl.json"),
            r#"{"strings":{"c":{"one":"{count}"}}}"#,
        )
        .unwrap();
        // Plural with unknown CLDR category
        std::fs::write(
            dir.join("uk.json"),
            r#"{"strings":{"c":{"several":"{count}","other":"{count}"}}}"#,
        )
        .unwrap();

        let locales = load_locales(&tmp, None);
        let codes: Vec<&str> = locales.iter().map(|l| l.meta.code.as_str()).collect();
        assert_eq!(codes, vec!["en", "ar"]);
        assert_eq!(locales[1].meta.dir, TextDir::Rtl);
        assert_eq!(locales[1].meta.english_name, "Arabic");
        assert_eq!(locales[1].meta.hash.len(), 8);
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn from_config_resolves_default_locale_and_catalog_lookup() {
        let tmp = temp_test_dir("resolve");
        std::fs::create_dir_all(tmp.join("locales")).unwrap();
        std::fs::write(
            tmp.join("locales/ru.json"),
            r#"{"_meta":{"code":"ru","name":"Русский"},"strings":{"nav.docs":"Документация"}}"#,
        )
        .unwrap();

        let defaults = I18nData::from_config(None, &tmp);
        assert_eq!(defaults.default_locale, "en");
        assert!(defaults.detect_browser);

        let ru_cfg = I18nConfig {
            default_locale: Some("ru".to_string()),
            locales_dir: None,
            detect_browser: false,
        };
        let ru_data = I18nData::from_config(Some(&ru_cfg), &tmp);
        assert_eq!(ru_data.default_locale, "ru");
        assert!(!ru_data.detect_browser);

        let ru_hash = ru_data
            .locales
            .iter()
            .find(|l| l.code == "ru")
            .unwrap()
            .hash
            .clone();
        assert_eq!(ru_hash.len(), 8);
        assert_eq!(
            ru_data.lookup_catalog("ru", Some(&ru_hash)).map(|(_, i)| i),
            Some(true)
        );
        assert_eq!(
            ru_data.lookup_catalog("ru", None).map(|(_, i)| i),
            Some(false)
        );
        assert_eq!(
            ru_data
                .lookup_catalog("ru", Some("deadbeef"))
                .map(|(_, i)| i),
            Some(false)
        );
        assert_eq!(
            ru_data.lookup_catalog("en", Some("")).map(|(_, i)| i),
            Some(false)
        );
        assert!(ru_data.lookup_catalog("xx", None).is_none());
        assert!(ru_data.lookup_catalog("../ru", None).is_none());

        let unknown = I18nConfig {
            default_locale: Some("de".to_string()),
            locales_dir: None,
            detect_browser: true,
        };
        assert_eq!(
            I18nData::from_config(Some(&unknown), &tmp).default_locale,
            "en"
        );

        let invalid = I18nConfig {
            default_locale: Some("../ru".to_string()),
            locales_dir: None,
            detect_browser: true,
        };
        assert_eq!(
            I18nData::from_config(Some(&invalid), &tmp).default_locale,
            "en"
        );

        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn parse_doc_front_matter_extracts_hash_and_handles_missing() {
        let valid_hash = "a".repeat(64);
        let input = format!("---\nsource_sha256: \"{valid_hash}\"\n---\n# Title\nBody\n");
        let (hash, body) = parse_doc_front_matter(&input);
        assert_eq!(hash.as_deref(), Some(valid_hash.as_str()));
        assert_eq!(body, "# Title\nBody\n");

        let upper_hash = "B".repeat(64);
        let crlf = format!("---\r\nsource_sha256: {upper_hash}\r\n---\r\n# Заголовок\r\n");
        let (hash2, body2) = parse_doc_front_matter(&crlf);
        assert_eq!(hash2, Some("b".repeat(64)));
        assert_eq!(body2, "# Заголовок\r\n");

        let plain = "# No front matter\nHello\n";
        assert_eq!(parse_doc_front_matter(plain), (None, plain));

        let unclosed = format!("---\nsource_sha256: {valid_hash}\n# Missing end\n");
        assert_eq!(parse_doc_front_matter(&unclosed), (None, unclosed.as_str()));

        let bad_hash = "---\nsource_sha256: not-a-sha256\n---\n# Body\n";
        assert_eq!(parse_doc_front_matter(bad_hash), (None, "# Body\n"));

        let bom = format!("\u{feff}---  \nsource_sha256: {valid_hash}\n--- \t\n# Title\n");
        assert_eq!(
            parse_doc_front_matter(&bom),
            (Some(valid_hash.clone()), "# Title\n")
        );
        let no_body = format!("---\nsource_sha256: {valid_hash}\n---");
        assert_eq!(
            parse_doc_front_matter(&no_body),
            (Some(valid_hash.clone()), "")
        );
        assert_eq!(
            parse_doc_front_matter("\u{feff}# Plain\n"),
            (None, "# Plain\n")
        );
    }

    #[test]
    fn render_safe_markdown_strips_html_and_blocks_unsafe_urls() {
        let md = r#"# Обзор

| Key | Value |
|---|---|
| a | b |

```toml
default_locale = "ru"
```

<script>alert(1)</script>
Inline <b>raw</b> tag. <a id="kept-anchor"></a>Anchored <a id="x" onclick="y"></a>text.

- [Safe](https://example.com)
- [Relative](api.md#auth)
- [Mail](mailto:ops@example.com)
- [Bad JS](javascript:alert(1))
- [Bad VB](vbscript:msgbox(1))
- [Bad Data](data:text/html,<script>alert(1)</script>)
- [ProtoRel](//evil.example/x)
![Bad Img](data:image/svg+xml,<svg/>)
"#;
        let (title, html) = render_safe_markdown(md, "overview", None);
        assert_eq!(title, "Обзор");
        assert!(
            html.contains(r#"<a id="kept-anchor"></a>Anchored"#),
            "{html}"
        );
        assert!(!html.contains("onclick"), "{html}");
        assert!(html.contains("<table>"));
        assert!(html.contains("<code class=\"language-toml\">"));
        assert!(html.contains("default_locale"));
        assert!(html.contains("https://example.com"));
        assert!(html.contains("api.md#auth"));
        assert!(html.contains("mailto:ops@example.com"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("<b>"));
        assert!(!html.to_ascii_lowercase().contains("javascript:"));
        assert!(!html.to_ascii_lowercase().contains("vbscript:"));
        assert!(!html.to_ascii_lowercase().contains("data:"));
        assert!(!html.contains("//evil.example"));
        assert!(html.contains("Bad JS"));
    }

    #[test]
    fn load_locales_loads_docs_detects_staleness_and_blocks_symlink_escape() {
        let tmp = temp_test_dir("docs-pack");
        let outside = temp_test_dir("docs-outside");
        let ru_docs = tmp.join("locales/ru/docs");
        let ext_ru_docs = outside.join("ext/ru/docs");
        std::fs::create_dir_all(&ru_docs).unwrap();
        std::fs::create_dir_all(&ext_ru_docs).unwrap();

        std::fs::write(
            tmp.join("locales/ru/locale.json"),
            r#"{"_meta":{"code":"ru","name":"Русский"},"strings":{}}"#,
        )
        .unwrap();

        let (fresh_slug, _, _, fresh_hash) = DOCS[0];
        let (stale_slug, _, _, _) = DOCS[1];
        let (escape_slug, _, _, _) = DOCS[2];

        std::fs::write(
            ru_docs.join(format!("{fresh_slug}.md")),
            format!("---\nsource_sha256: {fresh_hash}\n---\n# Свежий\nТекст\n"),
        )
        .unwrap();
        std::fs::write(
            ru_docs.join(format!("{stale_slug}.md")),
            format!(
                "---\nsource_sha256: {}\n---\n# Устаревший\nТекст\n",
                "0".repeat(64)
            ),
        )
        .unwrap();
        // Unknown slug is ignored.
        std::fs::write(ru_docs.join("unknown-slug.md"), "# Ignored\n").unwrap();

        #[cfg(unix)]
        {
            let secret = outside.join("secret.md");
            std::fs::write(&secret, "# Secret\n").unwrap();
            std::os::unix::fs::symlink(&secret, ru_docs.join(format!("{escape_slug}.md"))).unwrap();
        }

        // Higher-precedence flat override preserves translated docs from lower-precedence pack.
        let ext_dir = outside.join("ext");
        std::fs::write(
            ext_dir.join("ru.json"),
            r#"{"_meta":{"code":"ru","name":"Русский (ext)"},"strings":{"a":"b"}}"#,
        )
        .unwrap();

        let data = I18nData::from_config(
            Some(&I18nConfig {
                default_locale: Some("ru".to_string()),
                locales_dir: Some(ext_dir),
                detect_browser: true,
            }),
            &tmp,
        );
        let sections = data.render_docs(Some("ru"));
        assert_eq!(sections.len(), DOCS.len());
        assert_eq!(sections[0].slug, fresh_slug);
        assert_eq!(sections[0].lang, "ru");
        assert!(!sections[0].outdated);
        assert_eq!(sections[0].title, "Свежий");

        assert_eq!(sections[1].slug, stale_slug);
        assert_eq!(sections[1].lang, "ru");
        assert!(sections[1].outdated);

        // Escaped symlink falls back to English.
        assert_eq!(sections[2].slug, escape_slug);
        assert_eq!(sections[2].lang, "en");
        assert!(!sections[2].outdated);

        // Unknown / invalid lang falls back to English.
        let en_sections = data.render_docs(Some("../ru"));
        assert!(en_sections.iter().all(|s| s.lang == "en" && !s.outdated));

        std::fs::remove_dir_all(&tmp).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[test]
    fn load_locales_attaches_docs_to_flat_pack_and_overrides_from_locales_dir() {
        let tmp = temp_test_dir("flat-docs-static");
        let ext_dir = temp_test_dir("flat-docs-ext");
        let static_locales = tmp.join("locales");
        let static_ru_docs = static_locales.join("ru/docs");
        let static_zz_docs = static_locales.join("zz/docs");
        let ext_ru_docs = ext_dir.join("ru/docs");
        std::fs::create_dir_all(&static_ru_docs).unwrap();
        std::fs::create_dir_all(&static_zz_docs).unwrap();
        std::fs::create_dir_all(&ext_ru_docs).unwrap();

        std::fs::write(
            static_locales.join("ru.json"),
            r#"{"_meta":{"code":"ru","name":"Русский"},"strings":{}}"#,
        )
        .unwrap();

        let (slug0, _, _, hash0) = DOCS[0];
        let (slug1, _, _, hash1) = DOCS[1];
        std::fs::write(
            static_ru_docs.join(format!("{slug0}.md")),
            format!("---\nsource_sha256: {hash0}\n---\n# Базовый 0\nТекст\n"),
        )
        .unwrap();
        std::fs::write(
            static_ru_docs.join(format!("{slug1}.md")),
            format!("---\nsource_sha256: {hash1}\n---\n# Базовый 1\nТекст\n"),
        )
        .unwrap();
        std::fs::write(
            ext_ru_docs.join(format!("{slug0}.md")),
            format!("---\nsource_sha256: {hash0}\n---\n# Внешний 0\nТекст\n"),
        )
        .unwrap();
        std::fs::write(
            static_zz_docs.join(format!("{slug0}.md")),
            format!("---\nsource_sha256: {hash0}\n---\n# Лишний\nТекст\n"),
        )
        .unwrap();

        let data = I18nData::from_config(
            Some(&I18nConfig {
                default_locale: Some("ru".to_string()),
                locales_dir: Some(ext_dir.clone()),
                detect_browser: true,
            }),
            &tmp,
        );
        // Unregistered zz/docs must not create a zz locale.
        assert!(!data.locales.iter().any(|l| l.code == "zz"));
        assert_eq!(data.locales.len(), 2);

        let sections = data.render_docs(Some("ru"));
        assert_eq!(sections[0].lang, "ru");
        assert_eq!(sections[0].title, "Внешний 0");
        assert!(!sections[0].outdated);
        assert_eq!(sections[1].lang, "ru");
        assert_eq!(sections[1].title, "Базовый 1");
        assert!(!sections[1].outdated);

        std::fs::remove_dir_all(&tmp).ok();
        std::fs::remove_dir_all(&ext_dir).ok();
    }

    /// Links in `docs` (slug, html) to a section of a doc that has no such
    /// heading (or explicit `<a id>`), and how many section links there were.
    fn broken_section_links(docs: &[(&str, &str)]) -> (Vec<String>, usize) {
        let anchors: HashMap<&str, Vec<String>> = docs
            .iter()
            .map(|(slug, html)| (*slug, crate::doc_anchors::anchors_in_html(html)))
            .collect();
        let mut bad = Vec::new();
        let mut checked = 0;
        for (slug, html) in docs {
            for part in html.split("href=\"").skip(1) {
                let href = &part[..part.find('"').unwrap_or(0)];
                let (target, anchor) = match href.split_once('#') {
                    Some(("", a)) => (*slug, a),
                    Some((file, a)) => match file.strip_suffix(".md") {
                        Some(t) if anchors.contains_key(t) => (t, a),
                        _ => continue,
                    },
                    None => continue,
                };
                checked += 1;
                let target_html = docs.iter().find(|d| d.0 == target).map_or("", |d| d.1);
                if !anchors[target].iter().any(|x| x == anchor)
                    && !target_html.contains(&format!("id=\"{anchor}\""))
                {
                    bad.push(format!("{slug}: {href}"));
                }
            }
        }
        (bad, checked)
    }

    /// Every `other.md#section` and `#section` link in the English docs lands
    /// on a heading (or an explicit `<a id>`), so the Docs page can follow it.
    #[test]
    fn english_doc_links_point_at_real_sections() {
        let docs: Vec<(&str, &str)> = DOCS.iter().map(|(s, _, h, _)| (*s, *h)).collect();
        let (bad, checked) = broken_section_links(&docs);
        assert!(checked > 100, "only {checked} links found");
        assert!(
            bad.is_empty(),
            "links to missing sections:\n{}",
            bad.join("\n")
        );
    }

    /// The same in each shipped translation: its headings take the English
    /// anchors by position, so links kept in English still land.
    #[test]
    fn translated_doc_links_point_at_real_sections() {
        let data = I18nData::from_config(None, Path::new("static"));
        let mut failures = Vec::new();
        for lang in ["de", "es", "pl", "ru"] {
            let sections = data.render_docs(Some(lang));
            let docs: Vec<(&str, &str)> = sections
                .iter()
                .map(|s| (s.slug.as_str(), s.html.as_str()))
                .collect();
            let (bad, _) = broken_section_links(&docs);
            failures.extend(bad.into_iter().map(|b| format!("{lang}/{b}")));
        }
        assert!(
            failures.is_empty(),
            "links to missing sections:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn shipped_locale_docs_parse_and_render() {
        let data = I18nData::from_config(None, Path::new("static"));
        let known_slugs: std::collections::HashSet<&str> =
            DOCS.iter().map(|(slug, _, _, _)| *slug).collect();
        let locales_dir = Path::new("static/locales");
        let mut checked_docs = 0usize;

        for entry in std::fs::read_dir(locales_dir).expect("read static/locales") {
            let entry = entry.expect("dir entry");
            let lang_dir = entry.path();
            if !lang_dir.is_dir() {
                continue;
            }
            let docs_dir = lang_dir.join("docs");
            if !docs_dir.is_dir() {
                continue;
            }
            let lang = entry
                .file_name()
                .into_string()
                .expect("utf-8 locale directory name");
            let sections = data.render_docs(Some(&lang));
            assert_eq!(sections.len(), DOCS.len());
            let by_slug: HashMap<&str, &DocSection> =
                sections.iter().map(|s| (s.slug.as_str(), s)).collect();

            for doc_entry in std::fs::read_dir(&docs_dir).expect("read locale docs dir") {
                let doc_entry = doc_entry.expect("doc dir entry");
                let path = doc_entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("md") {
                    continue;
                }
                let slug = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .expect("utf-8 doc filename");
                assert!(
                    known_slugs.contains(slug),
                    "unknown doc slug {slug} in {}",
                    path.display()
                );

                let raw = std::fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
                let (hash, body) = parse_doc_front_matter(&raw);
                if raw.starts_with("---") {
                    assert!(
                        body.len() < raw.len(),
                        "unclosed front matter in {}",
                        path.display()
                    );
                    assert!(
                        hash.is_some(),
                        "invalid or missing source_sha256 in {}",
                        path.display()
                    );
                }
                assert!(
                    body.lines().any(|l| l.starts_with("# ")),
                    "missing '# ' title heading in {}",
                    path.display()
                );

                let section = by_slug
                    .get(slug)
                    .unwrap_or_else(|| panic!("missing rendered section {slug} for {lang}"));
                assert_eq!(section.lang, lang, "doc {slug} did not load for {lang}");
                assert!(!section.title.is_empty(), "empty title for {lang}/{slug}");
                assert!(!section.html.is_empty(), "empty html for {lang}/{slug}");
                checked_docs += 1;
            }
        }

        assert!(checked_docs > 0, "expected at least one shipped locale doc");
    }
}
