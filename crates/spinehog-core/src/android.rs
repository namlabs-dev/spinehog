//! Android support: reads the manifest inside an APK and judges what the app may do, and keeps what the
//! phone's Kotlin side reports (installed apps, security settings), because a sandboxed app cannot find
//! those out from Rust. The manifest reader works on every system, so a computer can check an APK too.

use crate::{tr, Finding};
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};

/// The app a scanned package file belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRef {
    pub package: String,
    pub label: String,
}

/// An app installed on this phone, as reported by the Android package manager.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct InstalledApp {
    pub package: String,
    pub label: String,
    pub version: String,
    /// The base package and its split packages.
    pub paths: Vec<PathBuf>,
    pub system: bool,
    /// Package name of the store that installed the app; empty when unknown.
    pub installer: String,
}

/// Security settings of this phone. `None` = Android did not say.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceFacts {
    pub release: String,
    pub sdk: u32,
    /// "YYYY-MM-DD"
    pub security_patch: String,
    pub screen_lock: Option<bool>,
    pub encrypted: Option<bool>,
    pub adb: Option<bool>,
    pub developer_options: Option<bool>,
    pub rooted: Option<bool>,
    /// Apps (labels) outside the system that can read the screen through an accessibility service.
    pub accessibility_apps: Vec<String>,
    /// Apps (labels) with device administrator rights.
    pub admin_apps: Vec<String>,
}

static APPS: Lazy<RwLock<Vec<InstalledApp>>> = Lazy::new(Default::default);
static DEVICE: Lazy<RwLock<Option<DeviceFacts>>> = Lazy::new(Default::default);

pub fn set_installed_apps(apps: Vec<InstalledApp>) {
    *APPS.write() = apps;
}

pub fn set_device(facts: DeviceFacts) {
    *DEVICE.write() = Some(facts);
}

pub fn device() -> Option<DeviceFacts> {
    DEVICE.read().clone()
}

/// Package files of the apps the user installed. System apps are part of the verified system image.
pub fn user_app_files() -> Vec<PathBuf> {
    APPS.read().iter().filter(|a| !a.system).flat_map(|a| a.paths.iter().cloned()).collect()
}

/// The installed app that owns this package file.
pub fn installed_app(path: &Path) -> Option<InstalledApp> {
    APPS.read().iter().find(|a| a.paths.iter().any(|p| p == path)).cloned()
}

/// Stores that check apps before publishing them.
fn from_store(installer: &str) -> bool {
    matches!(
        installer,
        "com.android.vending"
            | "com.sec.android.app.samsungapps"
            | "com.amazon.venezia"
            | "com.huawei.appmarket"
            | "com.xiaomi.mipicks"
            | "org.fdroid.fdroid"
    )
}

/// What the manifest of a package says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    pub package: String,
    pub permissions: BTreeSet<String>,
    /// Permissions that guard the app's own services and receivers (they show what the system lets it do).
    pub bound: BTreeSet<String>,
    /// The app shows an icon in the launcher.
    pub launcher: bool,
}

const MANIFEST: &str = "AndroidManifest.xml";
const MANIFEST_MAX: u64 = 8 * 1024 * 1024;

/// Read the manifest of an APK. `None` when the archive is not an Android package.
pub fn read_manifest<R: Read + std::io::Seek>(reader: R) -> Option<Manifest> {
    let mut zip = zip::ZipArchive::new(reader).ok()?;
    let entry = zip.by_name(MANIFEST).ok()?;
    let mut raw = Vec::new();
    entry.take(MANIFEST_MAX).read_to_end(&mut raw).ok()?;
    parse_manifest(&raw)
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?) as usize)
}

fn u32_at(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}

/// Android's string pool: UTF-8 or UTF-16, each string with its length in front.
fn string_pool(c: &[u8]) -> Option<Vec<String>> {
    let (count, flags, start) = (u32_at(c, 8)?, u32_at(c, 16)?, u32_at(c, 20)?);
    let header = u16_at(c, 2)?;
    let utf8 = flags & 0x100 != 0;
    let one = |i: usize| -> Option<String> {
        let mut at = start.checked_add(u32_at(c, header + i * 4)?)?;
        if utf8 {
            // Two lengths (characters, then bytes) of one or two bytes each.
            let mut len = 0;
            for _ in 0..2 {
                let first = *c.get(at)? as usize;
                at += 1;
                len = first;
                if first & 0x80 != 0 {
                    len = (first & 0x7F) << 8 | *c.get(at)? as usize;
                    at += 1;
                }
            }
            Some(String::from_utf8_lossy(c.get(at..at.checked_add(len)?)?).into_owned())
        } else {
            let mut len = u16_at(c, at)?;
            at += 2;
            if len & 0x8000 != 0 {
                len = (len & 0x7FFF) << 16 | u16_at(c, at)?;
                at += 2;
            }
            let units: Vec<u16> = c
                .get(at..at.checked_add(len * 2)?)?
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
    };
    // A damaged entry must not hide the others.
    Some((0..count.min(c.len() / 4)).map(|i| one(i).unwrap_or_default()).collect())
}

/// Parse Android's binary XML. Only the few elements used here are read.
pub fn parse_manifest(raw: &[u8]) -> Option<Manifest> {
    const POOL: usize = 0x0001;
    const RESOURCE_MAP: usize = 0x0180;
    const START: usize = 0x0102;
    const ATTR_NAME: usize = 0x0101_0003;
    const ATTR_PERMISSION: usize = 0x0101_0006;
    if u16_at(raw, 0)? != 0x0003 {
        return None;
    }
    let mut m = Manifest::default();
    let (mut strings, mut ids): (Vec<String>, Vec<usize>) = (vec![], vec![]);
    let mut at = u16_at(raw, 2)?;
    while let (Some(kind), Some(size)) = (u16_at(raw, at), u32_at(raw, at + 4)) {
        let Some(c) = at.checked_add(size).and_then(|end| raw.get(at..end)).filter(|c| c.len() >= 8) else { break };
        match kind {
            POOL if strings.is_empty() => strings = string_pool(c).unwrap_or_default(),
            RESOURCE_MAP => ids = c[8..].as_chunks::<4>().0.iter().filter_map(|b| u32_at(b, 0)).collect(),
            START => element(c, &strings, &ids, ATTR_NAME, ATTR_PERMISSION, &mut m).unwrap_or(()),
            _ => {}
        }
        at += size;
    }
    (!strings.is_empty()).then_some(m)
}

fn element(
    c: &[u8],
    strings: &[String],
    ids: &[usize],
    name_id: usize,
    perm_id: usize,
    m: &mut Manifest,
) -> Option<()> {
    let tag = strings.get(u32_at(c, 20)?)?.as_str();
    let (start, step, count) = (16 + u16_at(c, 24)?, u16_at(c, 26)?.max(20), u16_at(c, 28)?);
    let mut attrs: HashMap<&str, &str> = HashMap::new();
    for i in 0..count {
        let a = start + i * step;
        let key = u32_at(c, a + 4)?;
        // Packers blank the attribute names; the resource id still tells which one it is.
        let key = match ids.get(key) {
            Some(id) if *id == name_id => "name",
            Some(id) if *id == perm_id => "permission",
            _ => strings.get(key).map(String::as_str).unwrap_or(""),
        };
        const TYPE_STRING: u8 = 3;
        let value = if c.get(a + 15) == Some(&TYPE_STRING) { u32_at(c, a + 16)? } else { u32_at(c, a + 8)? };
        if let Some(v) = strings.get(value) {
            attrs.insert(key, v);
        }
    }
    let name = attrs.get("name").map(|s| s.to_string());
    match tag {
        "manifest" => m.package = attrs.get("package").map(|s| s.to_string()).unwrap_or_default(),
        "uses-permission" | "uses-permission-sdk-23" => m.permissions.extend(name),
        "service" | "receiver" => m.bound.extend(attrs.get("permission").map(|s| s.to_string())),
        "category" => {
            m.launcher |= matches!(
                name.as_deref(),
                Some("android.intent.category.LAUNCHER" | "android.intent.category.LEANBACK_LAUNCHER")
            )
        }
        _ => {}
    }
    Some(())
}

/// Judge an app by what it asks for. Single permissions are normal; only combinations known from banking
/// trojans and spyware count, and they never reach "malicious" on their own.
pub fn judge(m: &Manifest, path: &Path) -> Vec<Finding> {
    let has = |p: &str| m.permissions.contains(&format!("android.permission.{p}"));
    let bound = |p: &str| m.bound.contains(&format!("android.permission.{p}"));
    let sms = has("RECEIVE_SMS") || has("READ_SMS");
    let screen = bound("BIND_ACCESSIBILITY_SERVICE");
    let spying = [
        has("RECORD_AUDIO"),
        has("ACCESS_FINE_LOCATION"),
        has("READ_CALL_LOG"),
        has("READ_CONTACTS"),
        has("CAMERA"),
        sms,
        screen,
        bound("BIND_NOTIFICATION_LISTENER_SERVICE"),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    let split = m.permissions.is_empty() && m.bound.is_empty();
    let name = if screen && sms && (has("SYSTEM_ALERT_WINDOW") || has("REQUEST_INSTALL_PACKAGES")) {
        "Android-Banker-Permissions"
    } else if !m.launcher && !split && has("INTERNET") && spying >= 4 {
        "Android-Hidden-Spy"
    } else if !m.launcher && !split && has("INTERNET") && has("RECEIVE_SMS") {
        "Android-Hidden-SMS"
    } else {
        return vec![];
    };
    if installed_app(path).is_some_and(|a| from_store(&a.installer)) {
        let mut f = Finding::localized("heuristic", name, &[], 0);
        f.description = format!("{} {}", f.description, tr!("finding.android.from_store"));
        return vec![f];
    }
    vec![Finding::localized("heuristic", name, &[], 45)]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds binary XML the way Android's packager does.
    struct Axml {
        strings: Vec<String>,
        body: Vec<u8>,
        utf8: bool,
    }

    impl Axml {
        fn new(utf8: bool) -> Self {
            // The first two strings belong to the resource map; their text is blank, as packers leave it.
            Self { strings: vec![String::new(), String::new()], body: vec![], utf8 }
        }

        fn id(&mut self, s: &str) -> u32 {
            if let Some(i) = self.strings.iter().skip(2).position(|x| x == s) {
                return i as u32 + 2;
            }
            self.strings.push(s.into());
            self.strings.len() as u32 - 1
        }

        fn tag(&mut self, tag: &str, attrs: &[(&str, &str)]) -> &mut Self {
            let tag = self.id(tag);
            let attrs: Vec<(u32, u32)> = attrs
                .iter()
                .map(|(k, v)| {
                    let k = match *k {
                        "name" => 0,
                        "permission" => 1,
                        other => self.id(other),
                    };
                    (k, self.id(v))
                })
                .collect();
            let mut c = vec![0x02, 0x01, 16, 0];
            c.extend((36 + attrs.len() as u32 * 20).to_le_bytes());
            c.extend([0; 8]);
            c.extend(u32::MAX.to_le_bytes());
            c.extend(tag.to_le_bytes());
            for v in [20u16, 20, attrs.len() as u16, 0, 0, 0] {
                c.extend(v.to_le_bytes());
            }
            for (k, v) in attrs {
                c.extend(u32::MAX.to_le_bytes());
                c.extend(k.to_le_bytes());
                c.extend(v.to_le_bytes());
                c.extend([8, 0, 0, 3]);
                c.extend(v.to_le_bytes());
            }
            self.body.extend(c);
            self
        }

        fn build(&self) -> Vec<u8> {
            let (mut offsets, mut data) = (vec![], vec![]);
            for s in &self.strings {
                offsets.extend((data.len() as u32).to_le_bytes());
                if self.utf8 {
                    data.extend([s.chars().count() as u8, s.len() as u8]);
                    data.extend(s.as_bytes());
                    data.push(0);
                } else {
                    data.extend((s.encode_utf16().count() as u16).to_le_bytes());
                    s.encode_utf16().for_each(|u| data.extend(u.to_le_bytes()));
                    data.extend([0, 0]);
                }
            }
            data.resize(data.len().next_multiple_of(4), 0);
            let start = 28 + offsets.len() as u32;
            let mut pool = vec![1, 0, 28, 0];
            pool.extend((start + data.len() as u32).to_le_bytes());
            for v in [self.strings.len() as u32, 0, if self.utf8 { 0x100 } else { 0 }, start, 0] {
                pool.extend(v.to_le_bytes());
            }
            pool.extend(offsets);
            pool.extend(data);
            pool.extend([0x80, 0x01, 8, 0, 16, 0, 0, 0]);
            pool.extend(0x0101_0003u32.to_le_bytes());
            pool.extend(0x0101_0006u32.to_le_bytes());
            pool.extend(&self.body);
            let mut out = vec![3, 0, 8, 0];
            out.extend((8 + pool.len() as u32).to_le_bytes());
            out.extend(pool);
            out
        }
    }

    fn app(utf8: bool, permissions: &[&str], service: Option<&str>, launcher: bool) -> Vec<u8> {
        let mut x = Axml::new(utf8);
        x.tag("manifest", &[("package", "com.example.app")]);
        for p in permissions {
            x.tag("uses-permission", &[("name", &format!("android.permission.{p}"))]);
        }
        if let Some(s) = service {
            x.tag("service", &[("name", ".S"), ("permission", &format!("android.permission.{s}"))]);
        }
        if launcher {
            x.tag("category", &[("name", "android.intent.category.LAUNCHER")]);
        }
        x.build()
    }

    fn names(raw: &[u8]) -> Vec<String> {
        judge(&parse_manifest(raw).unwrap(), Path::new("/x.apk")).into_iter().map(|f| f.name).collect()
    }

    #[test]
    fn reads_both_string_encodings() {
        for utf8 in [true, false] {
            let m = parse_manifest(&app(utf8, &["INTERNET", "READ_SMS"], Some("BIND_ACCESSIBILITY_SERVICE"), true))
                .unwrap();
            assert_eq!(m.package, "com.example.app");
            assert!(m.launcher);
            assert!(m.permissions.contains("android.permission.READ_SMS"));
            assert!(m.bound.contains("android.permission.BIND_ACCESSIBILITY_SERVICE"));
        }
    }

    #[test]
    fn flags_trojan_combinations_only() {
        let banker =
            app(true, &["INTERNET", "READ_SMS", "SYSTEM_ALERT_WINDOW"], Some("BIND_ACCESSIBILITY_SERVICE"), true);
        assert_eq!(names(&banker), ["Android-Banker-Permissions"]);
        assert_eq!(names(&app(true, &["INTERNET", "RECEIVE_SMS"], None, false)), ["Android-Hidden-SMS"]);
        let spy = ["INTERNET", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "READ_CALL_LOG", "READ_CONTACTS"];
        assert_eq!(names(&app(true, &spy, None, false)), ["Android-Hidden-Spy"]);
        // A messenger, a password manager and a split package are ordinary.
        assert!(names(&app(true, &["INTERNET", "READ_SMS", "RECEIVE_SMS", "READ_CONTACTS", "CAMERA"], None, true))
            .is_empty());
        assert!(names(&app(true, &["INTERNET", "SYSTEM_ALERT_WINDOW"], Some("BIND_ACCESSIBILITY_SERVICE"), true))
            .is_empty());
        assert!(names(&app(true, &[], None, false)).is_empty());
    }

    #[test]
    fn store_apps_are_not_scored() {
        let raw = app(true, &["INTERNET", "READ_SMS", "SYSTEM_ALERT_WINDOW"], Some("BIND_ACCESSIBILITY_SERVICE"), true);
        let path = PathBuf::from("/data/app/store-test/base.apk");
        set_installed_apps(vec![InstalledApp {
            package: "com.example.app".into(),
            label: "Example".into(),
            paths: vec![path.clone()],
            installer: "com.android.vending".into(),
            ..Default::default()
        }]);
        let f = judge(&parse_manifest(&raw).unwrap(), &path);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].score, 0);
        assert_eq!(user_app_files(), [path]);
    }

    #[test]
    fn damaged_manifests_do_not_panic() {
        let good = app(true, &["INTERNET", "READ_SMS"], Some("BIND_ACCESSIBILITY_SERVICE"), true);
        for n in 0..good.len() {
            let _ = parse_manifest(&good[..n]);
            let mut bad = good.clone();
            bad[n] = 0xFF;
            let _ = parse_manifest(&bad);
        }
        assert_eq!(parse_manifest(b"<?xml version"), None);
    }
}
