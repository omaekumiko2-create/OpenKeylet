//! Cross-cutting platform utilities shared across GUI, headless, CLI, and MCP modules.

use crate::vault::Vault;
use anyhow::{Context, Result};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

/// Normalize a language preference string into one of OpenKeylet's supported
/// setting values: `"auto"`, `"en"`, `"zh"`, `"zh-TW"`, `"ja"`, `"ko"`, `"es"`.
pub fn normalize_language(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower == "auto" || lower == "system" {
        return "auto".to_owned();
    }
    if lower == "en" || lower.starts_with("en-") || lower.starts_with("en_") {
        return "en".to_owned();
    }
    if matches!(
        lower.as_str(),
        "zh-tw" | "zh_tw" | "zh-hk" | "zh_hk" | "zh-hant" | "zh_hant"
    ) || lower.starts_with("zh-tw")
        || lower.starts_with("zh_tw")
        || lower.starts_with("zh-hk")
        || lower.starts_with("zh_hk")
        || lower.starts_with("zh-hant")
        || lower.starts_with("zh_hant")
    {
        return "zh-TW".to_owned();
    }
    if lower == "zh" || lower.starts_with("zh-") || lower.starts_with("zh_") {
        return "zh".to_owned();
    }
    if lower == "ja" || lower.starts_with("ja-") || lower.starts_with("ja_") {
        return "ja".to_owned();
    }
    if lower == "ko" || lower.starts_with("ko-") || lower.starts_with("ko_") {
        return "ko".to_owned();
    }
    if lower == "es" || lower.starts_with("es-") || lower.starts_with("es_") {
        return "es".to_owned();
    }
    "auto".to_owned()
}

/// Normalize a concrete locale code into one of the 6 rendered UI languages
/// (defaulting to `"en"` when unknown or `"auto"`).
pub fn normalize_ui_lang(raw: &str) -> &'static str {
    match normalize_language(raw).as_str() {
        "zh-TW" => "zh-TW",
        "zh" => "zh",
        "ja" => "ja",
        "ko" => "ko",
        "es" => "es",
        _ => "en",
    }
}

/// Strip Windows verbatim `\\?\` / `\\?\UNC\` path prefixes for shell/process calls.
#[cfg(target_os = "windows")]
pub fn strip_windows_verbatim_prefix(path: &Path) -> String {
    let text = path.to_string_lossy();
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
    }
}

/// Locate the enclosing `.app` bundle directory on macOS if the executable runs inside one
/// (including when invoked through a symlink pointing into the bundle).
#[cfg(target_os = "macos")]
pub fn macos_app_bundle(executable: &Path) -> Option<PathBuf> {
    let find_bundle = |path: &Path| {
        path.ancestors()
            .find(|ancestor| ancestor.extension().is_some_and(|ext| ext == "app"))
            .map(Path::to_path_buf)
    };
    find_bundle(executable).or_else(|| {
        std::fs::canonicalize(executable)
            .ok()
            .and_then(|canonical| find_bundle(&canonical))
    })
}

/// Locate the bundled or adjacent `browser-extension` directory for an installed executable.
pub fn find_browser_extension_dir(executable: &Path) -> Option<PathBuf> {
    let has_manifest = |dir: &Path| dir.join("manifest.json").is_file();
    if let Some(adjacent) = executable
        .parent()
        .map(|parent| parent.join("browser-extension"))
        .filter(|dir| has_manifest(dir))
    {
        return Some(adjacent);
    }
    #[cfg(target_os = "macos")]
    if let Some(bundled) = macos_app_bundle(executable)
        .map(|bundle| bundle.join("Contents/Resources/browser-extension"))
        .filter(|dir| has_manifest(dir))
    {
        return Some(bundled);
    }
    None
}

/// Detect whether the current Linux desktop session runs under Wayland.
pub fn is_wayland_session() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var("XDG_SESSION_TYPE")
                .is_ok_and(|value| value.eq_ignore_ascii_case("wayland"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Launch the OpenKeylet desktop GUI in a fully detached process that never blocks
/// the caller's terminal or inherits stdout/stderr pipe handles (critical for CLI
/// invocations, installers, and AI agent shells on Windows/macOS/Linux).
#[cfg(feature = "gui")]
pub fn spawn_detached_gui(executable: &Path, extra_env: &[(&str, &str)]) -> Result<()> {
    #[cfg(windows)]
    {
        return spawn_detached_gui_windows(executable, extra_env);
    }

    #[cfg(not(windows))]
    {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        #[cfg(target_os = "macos")]
        if let Some(bundle) = macos_app_bundle(executable) {
            let mut open_cmd = Command::new("/usr/bin/open");
            if extra_env.iter().any(|(k, _)| *k == "OPENKEYLET_JUST_UPDATED") {
                open_cmd.arg("-n");
            } else {
                open_cmd.arg("-a");
            }
            open_cmd
                .arg(&bundle)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            for (k, v) in extra_env {
                open_cmd.env(k, v);
            }
            open_cmd
                .spawn()
                .with_context(|| format!("Unable to open {}", bundle.display()))?;
            return Ok(());
        }

        let mut command = Command::new(executable);
        command
            .arg("gui")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        for (k, v) in extra_env {
            command.env(k, v);
        }
        command
            .spawn()
            .with_context(|| format!("Unable to launch {}", executable.display()))?;
        Ok(())
    }
}

#[cfg(all(feature = "gui", windows))]
fn spawn_detached_gui_windows(executable: &Path, extra_env: &[(&str, &str)]) -> Result<()> {
    use std::collections::BTreeMap;
    use std::ffi::{OsString, c_void};
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS,
        PROCESS_INFORMATION, STARTUPINFOW,
    };
    use windows::core::{PCWSTR, PWSTR};

    let exe_clean = strip_windows_verbatim_prefix(executable);
    let app_w: Vec<u16> = OsString::from(&exe_clean)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut cmd_w: Vec<u16> = OsString::from(format!("\"{exe_clean}\" gui"))
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let env_block: Option<Vec<u16>> = if extra_env.is_empty() {
        None
    } else {
        // Case-insensitive sorted environment block required by Win32 CreateProcessW.
        let mut merged: BTreeMap<String, (OsString, OsString)> = BTreeMap::new();
        for (k, v) in std::env::vars_os() {
            merged.insert(k.to_string_lossy().to_ascii_uppercase(), (k, v));
        }
        for (k, v) in extra_env {
            merged.insert(
                k.to_ascii_uppercase(),
                (OsString::from(k), OsString::from(v)),
            );
        }
        let mut block = Vec::new();
        for (_, (k, v)) in merged {
            block.extend(k.encode_wide());
            block.push(b'=' as u16);
            block.extend(v.encode_wide());
            block.push(0);
        }
        block.push(0);
        Some(block)
    };

    let mut flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    let env_ptr = if let Some(ref block) = env_block {
        flags |= CREATE_UNICODE_ENVIRONMENT;
        Some(block.as_ptr() as *const c_void)
    } else {
        None
    };

    let si = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();

    // SAFETY: All pointers reference live null-terminated UTF-16 buffers for the duration
    // of `CreateProcessW`. `bInheritHandles = false` guarantees the detached GUI never
    // inherits parent stdout/stderr pipes or vault lock handles.
    unsafe {
        CreateProcessW(
            PCWSTR(app_w.as_ptr()),
            Some(PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            false,
            flags,
            env_ptr,
            PCWSTR::null(),
            &si,
            &mut pi,
        )
        .with_context(|| format!("Unable to launch {exe_clean}"))?;
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
    }
    Ok(())
}

/// Apply native OS rounded window corners (`DWMWCP_ROUND` on Windows 11,
/// transparent `NSWindow` + `CALayer` corner mask on macOS).
#[cfg(all(feature = "gui", windows))]
pub fn apply_native_rounded_corners(window: &tauri::WebviewWindow) -> Result<()> {
    use windows::Win32::Graphics::Dwm::{
        DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute,
    };

    let hwnd = window.hwnd().context("Unable to obtain window handle")?;
    let preference = DWMWCP_ROUND;
    unsafe {
        DwmSetWindowAttribute(
            windows::Win32::Foundation::HWND(hwnd.0),
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &preference as *const _ as *const _,
            size_of_val(&preference) as u32,
        )
        .context("Unable to request a rounded-corner window on Windows")?;
    }
    Ok(())
}

#[cfg(all(feature = "gui", target_os = "macos"))]
pub fn apply_native_rounded_corners(window: &tauri::WebviewWindow) -> Result<()> {
    use objc2_app_kit::{NSColor, NSWindow};

    const WINDOW_CORNER_RADIUS_PT: f64 = 8.0;
    let win_clone = window.clone();
    let _ = window.run_on_main_thread(move || {
        if let Ok(ptr) = win_clone.ns_window()
            && !ptr.is_null()
        {
            // SAFETY: `ns_window()` returns the valid `NSWindow` pointer owned by Tauri
            // on the AppKit main thread.
            let ns_window = unsafe { &*(ptr.cast::<NSWindow>()) };
            ns_window.setOpaque(false);
            let clear = NSColor::clearColor();
            ns_window.setBackgroundColor(Some(&clear));
            ns_window.setHasShadow(true);
            if let Some(content_view) = ns_window.contentView() {
                content_view.setWantsLayer(true);
                if let Some(layer) = content_view.layer() {
                    layer.setCornerRadius(WINDOW_CORNER_RADIUS_PT);
                    layer.setMasksToBounds(true);
                }
            }
            ns_window.invalidateShadow();
        }
    });
    Ok(())
}

#[cfg(all(feature = "gui", not(any(windows, target_os = "macos"))))]
pub fn apply_native_rounded_corners(_window: &tauri::WebviewWindow) -> Result<()> {
    Ok(())
}

/// Shared 1-second serialized rate-limiter for Owner PIN verification across
/// loopback HTTP/WS endpoints (`browser_vault` and `admin_server`).
pub async fn verify_pin_throttled(
    vault: &Vault,
    pin: &str,
    throttle: &Mutex<Instant>,
) -> Result<bool> {
    let mut next = throttle.lock().await;
    tokio::time::sleep(next.saturating_duration_since(Instant::now())).await;
    *next = Instant::now() + Duration::from_secs(1);
    drop(next);
    vault.verify_owner_pin(pin)
}

/// Resolve the stable launcher executable path used for MCP configs, OS shortcuts,
/// and autostart entries (handling Linux AppImage / `OPENKEYLET_LAUNCHER_PATH` and
/// legacy `KRU_LAUNCHER_PATH`).
pub fn launcher_executable() -> Result<PathBuf> {
    #[cfg(target_os = "linux")]
    if let Some(path) = validated_linux_launcher(
        std::env::var_os("OPENKEYLET_LAUNCHER_PATH")
            .or_else(|| std::env::var_os("KRU_LAUNCHER_PATH"))
            .map(PathBuf::from),
        std::env::var_os("APPIMAGE").map(PathBuf::from),
    ) {
        return Ok(path);
    }
    #[cfg(target_os = "linux")]
    if let Some(path) = std::env::var_os("APPIMAGE").map(PathBuf::from)
        && path.is_absolute()
        && path.is_file()
    {
        return Ok(path);
    }
    let current =
        std::env::current_exe().context("Unable to determine the OpenKeylet executable path")?;
    #[cfg(target_os = "macos")]
    {
        let direct_in_bundle = current
            .ancestors()
            .any(|ancestor| ancestor.extension().is_some_and(|ext| ext == "app"));
        if !direct_in_bundle
            && let Ok(canonical) = std::fs::canonicalize(&current)
            && canonical
                .ancestors()
                .any(|ancestor| ancestor.extension().is_some_and(|ext| ext == "app"))
        {
            return Ok(stable_launcher_executable(canonical));
        }
    }
    Ok(stable_launcher_executable(current))
}

pub(crate) fn stable_launcher_executable(current: PathBuf) -> PathBuf {
    let Some(parent) = current.parent() else {
        return current;
    };
    if !parent
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("deps"))
    {
        return current;
    }
    let Some(file_name) = current.file_name() else {
        return current;
    };
    let Some(release_dir) = parent.parent() else {
        return current;
    };
    let stable = release_dir.join(file_name);
    if stable.is_file() { stable } else { current }
}

#[cfg(target_os = "linux")]
fn validated_linux_launcher(
    candidate: Option<PathBuf>,
    appimage: Option<PathBuf>,
) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let candidate = candidate?;
    let appimage = appimage?;
    let metadata = candidate.metadata().ok()?;
    if !candidate.is_absolute()
        || !appimage.is_absolute()
        || !metadata.is_file()
        || metadata.permissions().mode() & 0o111 == 0
        || !appimage.is_file()
        || candidate.parent()?.canonicalize().ok()? != appimage.parent()?.canonicalize().ok()?
    {
        return None;
    }
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_normalization_handles_regions_and_auto() {
        assert_eq!(normalize_language(""), "auto");
        assert_eq!(normalize_language("system"), "auto");
        assert_eq!(normalize_language("en-US"), "en");
        assert_eq!(normalize_language("zh_CN"), "zh");
        assert_eq!(normalize_language("zh-HK"), "zh-TW");
        assert_eq!(normalize_language("zh-Hant-TW"), "zh-TW");
        assert_eq!(normalize_language("ja-JP"), "ja");
        assert_eq!(normalize_language("ko_KR"), "ko");
        assert_eq!(normalize_language("es-MX"), "es");
        assert_eq!(normalize_ui_lang("auto"), "en");
        assert_eq!(normalize_ui_lang("zh-Hant"), "zh-TW");
    }

    #[test]
    fn development_binary_registers_the_stable_release_launcher() {
        let directory = tempfile::tempdir().unwrap();
        let release = directory.path().join("release");
        let deps = release.join("deps");
        std::fs::create_dir_all(&deps).unwrap();
        let stable = release.join(if cfg!(windows) {
            "openkeylet.exe"
        } else {
            "openkeylet"
        });
        let development = deps.join(if cfg!(windows) {
            "openkeylet.exe"
        } else {
            "openkeylet"
        });
        std::fs::write(&stable, "stable").unwrap();
        std::fs::write(&development, "development").unwrap();

        assert_eq!(stable_launcher_executable(development), stable);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn portable_launcher_must_be_executable_and_beside_appimage() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let launcher = directory.path().join("openkeylet");
        let appimage = directory.path().join("OpenKeylet.AppImage");
        std::fs::write(&launcher, "#!/bin/sh\n").unwrap();
        std::fs::write(&appimage, "appimage").unwrap();
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            validated_linux_launcher(Some(launcher.clone()), Some(appimage.clone())),
            Some(launcher.clone())
        );

        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            validated_linux_launcher(Some(launcher), Some(appimage)),
            None
        );
    }
}
