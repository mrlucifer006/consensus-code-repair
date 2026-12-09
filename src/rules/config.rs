//! Configuration files: Android manifest and iOS plist hardening (Flutter and native mobile).

use std::sync::LazyLock;

use super::common::{apply, rule, PatternRule};
use crate::finding::{Category, Finding, Severity};
use crate::source::{SourceFile, View};

static ANDROID_MANIFEST: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    use Category::Vulnerabilities as V;
    vec![
        rule("android.cleartext-traffic", View::Raw, r#"android:usesCleartextTraffic\s*=\s*"true""#, V, Severity::Medium, 0.9,
            "Cleartext network traffic allowed",
            "usesCleartextTraffic=\"true\" permits unencrypted HTTP for the whole app. Remove it or scope exceptions with a network security config."),
        rule("android.debuggable", View::Raw, r#"android:debuggable\s*=\s*"true""#, V, Severity::High, 0.9,
            "Application marked debuggable",
            "A debuggable release build lets anyone attach a debugger and read app memory. Let the build type control this flag."),
        rule("android.allow-backup", View::Raw, r#"android:allowBackup\s*=\s*"true""#, V, Severity::Low, 0.7,
            "App data included in device backups",
            "allowBackup=\"true\" lets app data (tokens, databases) be extracted via adb backup or cloud backup. Disable it or define backup rules."),
    ]
});

static INFO_PLIST: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    vec![rule(
        "ios.arbitrary-loads",
        View::Raw,
        r"<key>\s*NSAllowsArbitraryLoads\s*</key>\s*<true\s*/>",
        Category::Vulnerabilities,
        Severity::Medium,
        0.9,
        "App Transport Security disabled",
        "NSAllowsArbitraryLoads=true disables ATS and allows cleartext HTTP. Use per-domain exceptions instead.",
    )]
});

pub fn analyze(sf: &SourceFile, out: &mut Vec<Finding>) {
    match sf.file_name() {
        "AndroidManifest.xml" => apply(sf, &ANDROID_MANIFEST, out),
        "Info.plist" => apply(sf, &INFO_PLIST, out),
        _ => {}
    }
}
