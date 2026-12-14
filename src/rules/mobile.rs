use super::{FileInfo, Rule};
use crate::{Family, Severity};

fn debug_source_set(f: &FileInfo) -> bool {
    let rel = f.rel.to_ascii_lowercase();
    let mut dirs: Vec<&str> = rel.split('/').collect();
    dirs.pop();
    dirs.windows(2).any(|w| w == ["src", "debug"])
}
fn manifest(f: &FileInfo) -> bool {
    f.name == "androidmanifest.xml"
}
fn release_manifest(f: &FileInfo) -> bool {
    manifest(f) && !debug_source_set(f)
}
fn gradle_build(f: &FileInfo) -> bool {
    f.name == "build.gradle" || f.name == "build.gradle.kts"
}
fn debuggable_files(f: &FileInfo) -> bool {
    release_manifest(f) || gradle_build(f)
}
fn net_config(f: &FileInfo) -> bool {
    f.ext == "xml" && !debug_source_set(f)
}
fn android_code(f: &FileInfo) -> bool {
    f.ext_in(&["java", "kt"])
}
fn js_code(f: &FileInfo) -> bool {
    f.ext_in(&["js", "jsx", "ts", "tsx"])
}
fn plist(f: &FileInfo) -> bool {
    f.ext == "plist"
}
// An Expo app has no Info.plist in the repo: it sets App Transport Security under `ios.infoPlist`
// in `app.json` or `app.config.js|ts`, and the build writes that into the real Info.plist.
fn plist_or_expo(f: &FileInfo) -> bool {
    plist(f)
        || matches!(
            f.name.as_str(),
            "app.json" | "app.config.js" | "app.config.ts"
        )
}
fn app_code(f: &FileInfo) -> bool {
    f.ext_in(&["swift", "m", "dart", "js", "jsx", "ts", "tsx", "kt", "java"])
}

macro_rules! rule {
    ($id:literal, $sev:ident, $files:ident, $pat:literal, $unless:expr, $msg:literal, $fix:literal) => {
        Rule {
            id: $id,
            family: Family::Mobile,
            severity: Severity::$sev,
            files: $files,
            pattern: $pat,
            unless: $unless,
            message: $msg,
            fix: $fix,
        }
    };
}

pub static RULES: &[Rule] = &[
    rule!(
        "mobile.android-debuggable",
        High,
        debuggable_files,
        r#"android:debuggable\s*=\s*["']true["']|\bdebuggable\s*(?:=\s*)?true\b|\bisDebuggable\s*=\s*true\b"#,
        None,
        "The app is debuggable; anyone with the APK can attach a debugger and read its memory.",
        "Remove android:debuggable, or the debuggable flag from the release build type; the build system sets it for debug builds only."
    ),
    rule!(
        "mobile.android-allow-backup",
        Low,
        manifest,
        r#"android:allowBackup\s*=\s*["']true["']"#,
        None,
        "App data can be copied off the device with adb backup.",
        "Set android:allowBackup=\"false\" or exclude sensitive files with backup rules."
    ),
    rule!(
        "mobile.android-cleartext",
        Medium,
        net_config,
        r#"android:usesCleartextTraffic\s*=\s*["']true["']|cleartextTrafficPermitted\s*=\s*["']true["']"#,
        None,
        "Plain HTTP traffic is allowed, so data can be read or changed on the network.",
        "Use HTTPS everywhere; allow cleartext only for specific debug domains."
    ),
    rule!(
        "mobile.android-exported-provider",
        High,
        manifest,
        r#"<provider\b[^>]*android:exported\s*=\s*["']true["'][^>]*>"#,
        Some(r"android:(?:[Pp]ermission|[Rr]ead[Pp]ermission)"),
        "A content provider is exported with no permission, so any app on the device can read its data.",
        "Set android:exported=\"false\", or protect it with android:permission."
    ),
    rule!(
        "mobile.webview-js-bridge",
        Medium,
        android_code,
        r"\baddJavascriptInterface\s*\(",
        None,
        "Native methods are exposed to JavaScript in a WebView; any page it loads can call them.",
        "Load only trusted local content in that WebView, or remove the bridge."
    ),
    // Java and Kotlin: only the setter call or `= true` turns it on; a bare name is a getter read,
    // a comment or a string there.
    rule!(
        "mobile.webview-file-access",
        High,
        android_code,
        r"setAllow(?:Universal|File)AccessFromFileURLs\s*\(\s*true\b|\ballow(?:Universal|File)AccessFromFileURLs\s*=\s*true\b",
        None,
        "A WebView lets file:// pages read other files and origins.",
        "Leave these settings false (the default)."
    ),
    // React Native: a bare `<WebView allowFileAccessFromFileURLs />` prop is `true`.
    rule!(
        "mobile.webview-file-access",
        High,
        js_code,
        r"(?m)setAllow(?:Universal|File)AccessFromFileURLs\s*\(\s*true|\ballow(?:Universal|File)AccessFromFileURLs(?:\s*=\s*(?:\{\s*true\s*\}|true\b)|[ \t]*(?:/>|>|$)|[ \t]+[a-zA-Z_])",
        None,
        "A WebView lets file:// pages read other files and origins.",
        "Leave these settings false (the default)."
    ),
    rule!(
        "mobile.world-readable",
        High,
        android_code,
        r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b",
        None,
        "A file or preferences store is readable or writable by every app on the device.",
        "Use MODE_PRIVATE, and a FileProvider to share specific files."
    ),
    rule!(
        "mobile.ios-ats-disabled",
        High,
        plist_or_expo,
        r#"<key>(?:NSAllowsArbitraryLoads(?:InWebContent|ForMedia)?|NS(?:Temporary)?ExceptionAllowsInsecureHTTPLoads)</key>\s*(?:<true\s*/>|<true>\s*</true>)|\bNS(?:AllowsArbitraryLoads(?:InWebContent|ForMedia)?|(?:Temporary)?ExceptionAllowsInsecureHTTPLoads)['"]?\s*:\s*true\b"#,
        None,
        "App Transport Security is off, so the app may load anything over plain HTTP.",
        "Remove NSAllowsArbitraryLoads and add narrow exceptions per domain if needed."
    ),
    rule!(
        "mobile.insecure-storage",
        Medium,
        app_code,
        r#"UserDefaults[^\n]*\.set(?:Value)?\((?:"([^"\n]{2,})")?[^\n]*forKey:\s*"[^"]*(?i:token|password|secret|jwt|session|pin)|(?i:prefs|preferences)\.set(?:String)?\(\s*['"][^'"]*(?i:token|password|secret|jwt|pin)(?:[^'"\n]*['"]\s*,\s*['"]([^'"\n]{2,})['"])?|(?:\.edit\(\)|\.edit\s*\{|\beditor\b)[^\n]*\bputString\(\s*"[^"]*(?i:token|password|secret|jwt)(?:[^"\n]*"\s*,\s*"([^"\n]{2,})")?|(?:AsyncStorage|localStorage|sessionStorage)\.setItem\(\s*['"][^'"]*(?i:token|password|secret|jwt|session)(?:[^'"\n]*['"]\s*,\s*['"]([^'"\n]{2,})['"])?"#,
        None,
        "A token or password is saved in plain storage that other code, backups or XSS can read.",
        "Use the Keychain (iOS), EncryptedSharedPreferences/Keystore (Android), flutter_secure_storage, or an httpOnly cookie on the web."
    ),
];

/// A rule whose match only counts inside a named block: the text from the innermost `{` before the
/// match up to the match must match `block`, and only in the files `files` names.
pub(crate) struct InBlock {
    pub id: &'static str,
    pub files: fn(&FileInfo) -> bool,
    pub block: &'static str,
}

/// Rules whose match only counts inside a named block. A Gradle build type is the case this exists
/// for: `debuggable true` under `release` ships a debuggable APK, and the same line under `debug`
/// is how a debug build is meant to look, so the line alone cannot tell them apart. The manifest
/// check is not listed, so `mobile.android-debuggable` still reports a manifest, which has no
/// block. A block that opens and closes again between the `release` line and the flag is not
/// read, so a nested block above the flag keeps it quiet rather than reporting the wrong line.
pub(crate) const IN_BLOCK: &[InBlock] = &[InBlock {
    id: "mobile.android-debuggable",
    files: gradle_build,
    block: r#"(?s)(?:\brelease\s*\(?\s*\)?|["']release["']\s*\)?)\s*\{[^{}]*$"#,
}];

#[cfg(test)]
mod tests {
    use super::{FileInfo, debug_source_set};

    #[test]
    fn debug_source_set_is_a_src_debug_directory() {
        for (rel, want) in [
            ("app/src/debug/AndroidManifest.xml", true),
            ("src/debug/res/xml/network_security_config.xml", true),
            ("App/Src/Debug/AndroidManifest.xml", true),
            ("app/src/main/AndroidManifest.xml", false),
            ("app/src/debugger/AndroidManifest.xml", false),
            ("debug/src/AndroidManifest.xml", false),
            ("src/debug", false),
        ] {
            assert_eq!(debug_source_set(&FileInfo::new(rel)), want, "{rel}");
        }
    }
}
