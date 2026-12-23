//! Localization for every user-facing string the engine produces
//! (finding descriptions, signature summaries, notifications, errors, CLI output).
//!
//! Catalogs live in `locales/<lang>.json` as flat `"dotted.key": "text"` maps and are
//! compiled into the binary. Placeholders use `{name}`. Lookup falls back to English,
//! then to the key itself, so a missing translation never breaks the UI.
//!
//! The active language is process-wide: set it once from the config (or the OS locale)
//! with [`set_lang`]; the GUI calls it again when the user switches language.

use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Display;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    Vi,
    Ja,
}

impl Lang {
    pub const ALL: [Lang; 3] = [Lang::En, Lang::Vi, Lang::Ja];

    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Vi => "vi",
            Lang::Ja => "ja",
        }
    }

    /// Native display name, e.g. for a language picker.
    pub fn native_name(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::Vi => "Tiếng Việt",
            Lang::Ja => "日本語",
        }
    }

    /// Parses a language tag such as `vi`, `ja-JP`, `en_US.UTF-8`. Unknown tags → `None`.
    pub fn parse(tag: &str) -> Option<Lang> {
        let t = tag.trim().to_ascii_lowercase();
        let primary = t.split(['-', '_', '.']).next().unwrap_or("");
        match primary {
            "en" => Some(Lang::En),
            "vi" => Some(Lang::Vi),
            "ja" => Some(Lang::Ja),
            _ => None,
        }
    }

    /// Language of the operating system, falling back to English.
    pub fn from_system() -> Lang {
        for var in ["SPINEHOG_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Some(l) = std::env::var(var).ok().as_deref().and_then(Lang::parse) {
                return l;
            }
        }
        sys_locale::get_locales().find_map(|l| Lang::parse(&l)).unwrap_or_default()
    }

    /// Resolves a config value: `""`/`"auto"` → OS language, otherwise the given tag.
    pub fn resolve(setting: &str) -> Lang {
        match setting.trim() {
            "" | "auto" => Lang::from_system(),
            s => Lang::parse(s).unwrap_or_else(Lang::from_system),
        }
    }

    fn index(self) -> u8 {
        self as u8
    }

    fn from_index(i: u8) -> Lang {
        match i {
            1 => Lang::Vi,
            2 => Lang::Ja,
            _ => Lang::En,
        }
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

pub fn set_lang(lang: Lang) {
    CURRENT.store(lang.index(), Ordering::Relaxed);
}

pub fn lang() -> Lang {
    Lang::from_index(CURRENT.load(Ordering::Relaxed))
}

type Catalog = HashMap<String, String>;

fn parse_catalog(name: &str, encoded: &[u8]) -> Catalog {
    serde_json::from_str(&crate::embedded::decode(encoded))
        .unwrap_or_else(|e| panic!("locale {name} is not valid JSON: {e}"))
}

static CATALOGS: Lazy<HashMap<Lang, Catalog>> = Lazy::new(|| {
    HashMap::from([
        (Lang::En, parse_catalog("en", include_bytes!(concat!(env!("OUT_DIR"), "/en.bin")))),
        (Lang::Vi, parse_catalog("vi", include_bytes!(concat!(env!("OUT_DIR"), "/vi.bin")))),
        (Lang::Ja, parse_catalog("ja", include_bytes!(concat!(env!("OUT_DIR"), "/ja.bin")))),
    ])
});

/// Raw lookup in a specific language (no fallback).
pub fn lookup(lang: Lang, key: &str) -> Option<&'static str> {
    CATALOGS.get(&lang).and_then(|c| c.get(key)).map(String::as_str)
}

/// Translated template for `key` in the current language (fallback: English, then the key).
pub fn template(key: &str) -> String {
    lookup(lang(), key).or_else(|| lookup(Lang::En, key)).map(str::to_owned).unwrap_or_else(|| key.to_owned())
}

/// Replaces `{name}` placeholders in `template`.
pub fn format(template: &str, args: &[(&str, &dyn Display)]) -> String {
    let mut out = template.to_owned();
    for (name, value) in args {
        out = out.replace(&format!("{{{name}}}"), &value.to_string());
    }
    out
}

/// Translates `key` with arguments, in the current language.
pub fn t(key: &str, args: &[(&str, &dyn Display)]) -> String {
    format(&template(key), args)
}

/// `tr!("key")` or `tr!("key", name = value, ...)` — translate in the current language.
#[macro_export]
macro_rules! tr {
    ($key:expr) => {
        $crate::i18n::t($key, &[])
    };
    ($key:expr, $($name:ident = $value:expr),+ $(,)?) => {
        $crate::i18n::t($key, &[$((stringify!($name), &$value as &dyn ::std::fmt::Display)),+])
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogs_have_the_same_keys() {
        let en: std::collections::BTreeSet<_> = CATALOGS[&Lang::En].keys().collect();
        for l in [Lang::Vi, Lang::Ja] {
            let other: std::collections::BTreeSet<_> = CATALOGS[&l].keys().collect();
            let missing: Vec<_> = en.difference(&other).collect();
            let extra: Vec<_> = other.difference(&en).collect();
            assert!(missing.is_empty(), "{} is missing keys: {missing:?}", l.code());
            assert!(extra.is_empty(), "{} has unknown keys: {extra:?}", l.code());
        }
    }

    #[test]
    fn placeholders_match_across_languages() {
        let re = |s: &str| -> std::collections::BTreeSet<String> {
            s.split('{').skip(1).filter_map(|p| p.split_once('}').map(|(n, _)| n.to_string())).collect()
        };
        for (key, en) in &CATALOGS[&Lang::En] {
            for l in [Lang::Vi, Lang::Ja] {
                if let Some(v) = CATALOGS[&l].get(key) {
                    assert_eq!(re(en), re(v), "placeholder mismatch for {key} in {}", l.code());
                }
            }
        }
    }

    #[test]
    fn parses_tags_and_formats() {
        assert_eq!(Lang::parse("ja-JP"), Some(Lang::Ja));
        assert_eq!(Lang::parse("vi_VN.UTF-8"), Some(Lang::Vi));
        assert_eq!(Lang::parse("fr"), None);
        assert_eq!(format("{a} and {b}", &[("a", &1), ("b", &"x")]), "1 and x");
    }
}
