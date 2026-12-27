use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Maximum size of a single locale JSON file (4 MiB).
const MAX_LOCALE_FILE_BYTES: u64 = 4 * 1024 * 1024;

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

/// A loaded locale definition with metadata and canonical JSON payload.
#[derive(Debug, Clone)]
pub struct LocaleEntry {
    pub meta: LocaleMeta,
    pub catalog_json: String,
}

/// Cached catalog JSON and content hash for a single registered locale.
#[derive(Clone)]
pub struct LocaleCatalogEntry {
    pub hash: String,
    pub json: String,
}

/// Loaded i18n configuration and locale catalogs shared via Extension.
#[derive(Clone)]
pub struct I18nData {
    pub default_locale: String,
    pub detect_browser: bool,
    pub locales: Vec<LocaleMeta>,
    pub catalogs: Arc<HashMap<String, LocaleCatalogEntry>>,
}

impl I18nData {
    /// Load locales from `<static_path>/locales/` and optional `[i18n].locales_dir`.
    pub fn from_config(i18n_cfg: Option<&crate::config::I18nConfig>, static_path: &Path) -> Self {
        let cfg = i18n_cfg.cloned().unwrap_or_default();
        let entries = load_locales(static_path, cfg.locales_dir.as_deref());
        let default_locale = resolve_default_locale(cfg.default_locale.as_deref(), &entries);
        let mut locales = Vec::with_capacity(entries.len());
        let mut catalogs = HashMap::with_capacity(entries.len());
        for entry in entries {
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
    })
}

fn upsert_locale(
    locales: &mut Vec<LocaleEntry>,
    index: &mut HashMap<String, usize>,
    entry: LocaleEntry,
) {
    match index.get(&entry.meta.code) {
        Some(&i) => locales[i] = entry,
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
            }
        }
    }

    flat_files.sort_by(|a, b| a.0.cmp(&b.0));
    pack_dirs.sort_by(|a, b| a.0.cmp(&b.0));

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
        if let Some(loaded) = load_locale_file(&code, &path) {
            upsert_locale(locales, index, loaded);
        }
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
}
