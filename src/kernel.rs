//! Browser kernels: the adryfish builds BonLogin downloads and kernels the user brings.
use crate::models::Profile;
use crate::platform::command;
use anyhow::{Context, Result, anyhow, bail};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::Stdio;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KernelEngine {
    #[default]
    Adryfish,
    /// CloakBrowser: the user downloads it and holds its license, BonLogin only starts the binary.
    Cloak,
    /// Moltskin's MIT Chromium build, with its own `--moltskin-*` switches. Chrome brand only.
    Moltskin,
}

#[derive(Debug, Clone)]
pub struct KernelInfo {
    pub path: PathBuf,
    /// Also the name profiles are pinned to.
    pub version_label: String,
    pub engine: KernelEngine,
}

/// `kernels/<name>/bon_kernel.json`, written by `bon-login kernel add`.
#[derive(serde::Serialize, serde::Deserialize)]
struct CustomKernel {
    path: PathBuf,
    engine: KernelEngine,
}

struct KernelRelease {
    engine: KernelEngine,
    version: &'static str,
    url: &'static str,
    sha256: &'static str,
}

impl KernelRelease {
    /// Folder name under `kernels/`, and the name profiles are pinned to.
    fn label(&self) -> String {
        format!("{}{}", if self.engine == KernelEngine::Moltskin { MOLTSKIN_PREFIX } else { "chromium-" }, self.version)
    }
}

const MOLTSKIN_PREFIX: &str = "moltskin-";

/// The Chrome version a profile pinned to a Moltskin kernel shows to websites.
pub fn moltskin_version(kernel_pin: &str) -> Option<&str> {
    kernel_pin.strip_prefix(MOLTSKIN_PREFIX)
}

/// The first entry is the default. 150 stays opt-in: upstream has open renderer crashes on canvas
/// readback with it (adryfish issues #94, #95, #104, #112, #114, #115), and it has no macOS build.
#[cfg(not(windows))]
const RELEASES: &[KernelRelease] = &[
    KernelRelease {
        engine: KernelEngine::Adryfish,
        version: "148.0.7778.215",
        url: "https://github.com/adryfish/fingerprint-chromium/releases/download/148.0.7778.215/ungoogled-chromium_148.0.7778.215-1.1_macos.dmg",
        sha256: "b72f091e2e1a7583eed389c4b8e3534ed355e568af8c8bbf8fc30a25e23ca679",
    },
    // Upstream ships no Intel Mac build.
    #[cfg(target_arch = "aarch64")]
    KernelRelease {
        engine: KernelEngine::Moltskin,
        version: "159.0.8154.113",
        url: "https://github.com/yushui2022/Moltskin-Browser/releases/download/chromium-kernels/moltskin-kernel-159.0.8154.113-macos-arm64-v118.tar.gz",
        sha256: "8f010b9c86949ba23b6fe3b6ccd951d86e967f3bf16df360d26192e169cb2314",
    },
];
#[cfg(windows)]
const RELEASES: &[KernelRelease] = &[
    KernelRelease {
        engine: KernelEngine::Adryfish,
        version: "148.0.7778.215",
        url: "https://github.com/adryfish/fingerprint-chromium/releases/download/148.0.7778.215/ungoogled-chromium_148.0.7778.215-1.1_windows_x64.zip",
        sha256: "9ef3f471b7a6641b4224532522b29141ce3746e27d55788d88e2fd951f362579",
    },
    KernelRelease {
        engine: KernelEngine::Adryfish,
        version: "150.0.7871.186",
        url: "https://github.com/adryfish/fingerprint-chromium/releases/download/150.0.7871.186/ungoogled-chromium_150.0.7871.186-1.1_windows_x64.zip",
        sha256: "4d549c326e51ebbabf562fd365eb5380d9d4a81200da2c60f075c688d9a77e03",
    },
    KernelRelease {
        engine: KernelEngine::Moltskin,
        version: "159.0.8154.113",
        url: "https://github.com/yushui2022/Moltskin-Browser/releases/download/chromium-kernels/moltskin-kernel-159.0.8154.113-windows-x64-v118.zip",
        sha256: "9981ae0aace7f164733ae67280623c90839e2412ecb2b3ecac5a1cf2020368af",
    },
];

const BINARY_SUFFIX: &str = if cfg!(windows) { "chrome.exe" } else { "Contents/MacOS/Chromium" };

pub fn app_support_dir() -> PathBuf {
    crate::db::app_data_dir().unwrap_or_else(|_| std::env::temp_dir().join("com.bonlogin.app"))
}

fn env_kernel() -> Option<KernelInfo> {
    let raw = std::env::var("BONLOGIN_CHROMIUM_PATH").ok()?;
    let path = PathBuf::from(raw.trim());
    path.is_file().then(|| KernelInfo {
        path,
        version_label: "Custom Kernel (BONLOGIN_CHROMIUM_PATH)".to_string(),
        engine: KernelEngine::Adryfish,
    })
}

/// The browser binary inside an unpacked kernel folder. The Windows zip wraps everything in one more folder.
fn binary_in(dir: &Path) -> Option<PathBuf> {
    let rel = if cfg!(windows) { "chrome.exe" } else { "Chromium.app/Contents/MacOS/Chromium" };
    let direct = dir.join(rel);
    if direct.is_file() {
        return Some(direct);
    }
    if !cfg!(windows) {
        return None;
    }
    std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path().join(rel)).find(|p| p.is_file())
}

fn version_key(label: &str) -> Vec<u32> {
    label.split(|c: char| !c.is_ascii_digit()).filter_map(|p| p.parse().ok()).collect()
}

/// Every installed kernel, the default for new profiles first: the tested adryfish release, then other
/// adryfish versions newest first, then the kernels the user added.
pub fn list_kernels() -> Vec<KernelInfo> {
    let mut roots = vec![app_support_dir().join("kernels")];
    let sys_kernels = crate::db::system_app_data_dir().join("kernels");
    if !roots.contains(&sys_kernels) {
        roots.push(sys_kernels);
    }
    let mut out: Vec<KernelInfo> = Vec::new();
    for root in &roots {
        let mut found = list_kernels_in(root);
        found.retain(|k| !out.iter().any(|o| o.version_label == k.version_label));
        out.extend(found);
    }
    let default_dir = RELEASES[0].label();
    out.sort_by_key(|k| {
        (
            k.version_label != default_dir,
            !k.version_label.starts_with("chromium-"),
            std::cmp::Reverse(version_key(&k.version_label)),
        )
    });
    let system_app = PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium");
    if out.is_empty() && cfg!(target_os = "macos") && system_app.is_file() {
        out.push(KernelInfo {
            path: system_app,
            version_label: "Applications/Chromium.app".to_string(),
            engine: KernelEngine::Adryfish,
        });
    }
    out
}

fn list_kernels_in(root: &Path) -> Vec<KernelInfo> {
    let mut out = Vec::new();
    // Chromium.app dropped straight into kernels/.
    if !cfg!(windows) && let Some(path) = binary_in(root) {
        out.push(KernelInfo {
            path,
            version_label: "adryfish Chromium (Bundled)".to_string(),
            engine: KernelEngine::Adryfish,
        });
    }
    for dir in std::fs::read_dir(root).into_iter().flatten().flatten().map(|e| e.path()) {
        let Some(name) = dir.file_name().and_then(|n| n.to_str()).filter(|n| !n.starts_with('.')) else {
            continue;
        };
        let custom = std::fs::read_to_string(dir.join("bon_kernel.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<CustomKernel>(&raw).ok());
        let (path, engine) = match custom {
            Some(c) if c.path.is_file() => (c.path, c.engine),
            Some(_) => continue,
            None => match binary_in(&dir) {
                Some(p) if name.starts_with(MOLTSKIN_PREFIX) => (p, KernelEngine::Moltskin),
                Some(p) => (p, KernelEngine::Adryfish),
                None => continue,
            },
        };
        out.push(KernelInfo { path, version_label: name.to_string(), engine });
    }
    out
}

/// The kernel new profiles start on.
pub fn locate_chromium_kernel() -> Option<KernelInfo> {
    env_kernel().or_else(|| list_kernels().into_iter().next())
}

/// The kernel this profile runs on. A pinned profile never moves to another version by itself:
/// a version jump changes the fingerprint of an account that already has history.
pub fn kernel_for_profile(profile: &Profile) -> Result<KernelInfo> {
    if let Some(k) = env_kernel() {
        return Ok(k);
    }
    pick_kernel(list_kernels(), profile)
}

fn pick_kernel(kernels: Vec<KernelInfo>, profile: &Profile) -> Result<KernelInfo> {
    if let Some(pin) = profile.pinned_kernel() {
        return kernels.into_iter().find(|k| k.version_label == pin).ok_or_else(|| {
            anyhow!(
                "Profile is pinned to kernel '{pin}', which is not installed. Reinstall it, or choose another \
                 one in Edit Profile > Hardware (CLI: bon-login profile update {} --kernel latest)",
                profile.short_id()
            )
        });
    }
    kernels.into_iter().next().ok_or_else(|| {
        anyhow!(
            "adryfish/fingerprint-chromium is not installed. Click 'Download Kernel' in the top bar \
             or run: bon-login kernel install"
        )
    })
}

/// Rewrites the adryfish flags for the engine that will read them. `exit_ip` is the proxy's checked exit.
/// Also returns the `TZ` the browser process needs, for engines without a time zone switch.
pub fn adapt_args(
    engine: KernelEngine,
    kernel_label: &str,
    profile: &Profile,
    exit_ip: Option<&str>,
    args: Vec<String>,
) -> Result<(Vec<String>, Option<String>)> {
    match engine {
        KernelEngine::Adryfish => Ok((args, None)),
        KernelEngine::Cloak => Ok((cloak_args(args), None)),
        KernelEngine::Moltskin => moltskin_args(kernel_label, profile, exit_ip, args),
    }
}

fn cloak_args(args: Vec<String>) -> Vec<String> {
    args.into_iter()
        .flat_map(|a| {
            if let Some(tz) = a.strip_prefix("--timezone=") {
                vec![format!("--fingerprint-timezone={tz}")]
            } else if let Some(langs) = a.strip_prefix("--accept-lang=") {
                vec![format!("--fingerprint-locale={langs}"), a.clone()]
            } else if a.starts_with("--disable-spoofing=") || a.starts_with("--fingerprint-brand=") {
                Vec::new()
            } else {
                vec![a]
            }
        })
        .collect()
}

/// WebGPU vendor, WebGPU architecture and WebGL parameter table for a WebGL renderer.
/// Architecture names follow Dawn's `gpu_info.json`, which is what real Chrome reports.
fn moltskin_gpu(renderer: &str) -> (&'static str, &'static str, &'static str) {
    let has = |s: &str| renderer.contains(s);
    if has("NVIDIA") {
        ("nvidia", if has("RTX 40") { "lovelace" } else { "ampere" }, "windows-nvidia")
    } else if has("AMD") {
        ("amd", "gcn-5", "windows-amd")
    } else if has("Mesa") {
        ("intel", "gen-9", "linux-mesa")
    } else if has("Intel") {
        let arch = if has("Arc(TM)") {
            "xe-lpg"
        } else if has("0x00003E") || has("0x00009B") {
            "gen-9"
        } else {
            "gen-12lp"
        };
        ("intel", arch, "windows-intel")
    } else {
        ("apple", "metal-3", "macos-apple")
    }
}

fn moltskin_args(
    kernel_label: &str,
    profile: &Profile,
    exit_ip: Option<&str>,
    args: Vec<String>,
) -> Result<(Vec<String>, Option<String>)> {
    use crate::models::{BrowserBrand, GpuSpoofMode, PlatformType};
    if profile.brand != BrowserBrand::Chrome {
        bail!(
            "Kernel '{kernel_label}' can only present itself as Chrome. Set Browser to Chrome, or choose another \
             kernel in Edit Profile"
        );
    }
    let version = kernel_label.trim_start_matches(MOLTSKIN_PREFIX);
    let major = version.split('.').next().unwrap_or(version);
    let os = profile.os_platform;
    let cross_os = os != PlatformType::HOST;
    let seed = profile.seed.max(1);

    let mut tz = None;
    let mut locale = "en-US".to_string();
    let mut out: Vec<String> = Vec::with_capacity(args.len() + 24);
    for a in args {
        if let Some(v) = a.strip_prefix("--timezone=") {
            tz = Some(v.to_string());
        } else if a.starts_with("--fingerprint") || a.starts_with("--disable-spoofing=") || (cross_os && a.starts_with("--window-size=")) {
            // Replaced below.
        } else if let Some(v) = a.strip_prefix("--disable-features=") {
            out.push(format!("--disable-features={v},Translate,TranslateUI"));
        } else if a == "--force-webrtc-ip-handling-policy" {
            out.push(format!("{a}=disable_non_proxied_udp"));
        } else {
            if let Some(v) = a.strip_prefix("--lang=") {
                locale = v.to_string();
            }
            out.push(a);
        }
    }

    let (family, arch, ua_os) = match os {
        PlatformType::Windows => ("windows", "x86_64", "Windows NT 10.0; Win64; x64"),
        PlatformType::MacOS => ("macos", "arm64", "Macintosh; Intel Mac OS X 10_15_7"),
        PlatformType::Linux => ("linux", "x86_64", "X11; Linux x86_64"),
    };
    let mut flags = vec![
        "--moltskin-hide-webdriver".to_string(),
        "--moltskin-port-scan-protection=1".to_string(),
        "--moltskin-brand=chrome".to_string(),
        format!("--moltskin-brand-version={major}.0.0.0"),
        format!("--moltskin-brand-full-version={version}"),
        format!("--moltskin-platform={family}:{}:{arch}", profile.os_version),
        format!("--moltskin-hardware-concurrency={}", profile.hardware_concurrency),
        format!("--moltskin-hardware-seed={seed}"),
        format!("--moltskin-locale={locale}"),
    ];
    if cfg!(target_os = "macos") {
        flags.push("--moltskin-quit-on-last-window-close".to_string());
    }
    for (on, name) in [
        (profile.spoof_canvas, "canvas"),
        (profile.spoof_audio, "audio"),
        (profile.spoof_client_rects, "client-rects"),
    ] {
        if on {
            flags.push(format!("--moltskin-{name}-noise={seed}"));
        }
    }
    // Another system's profile must never show this machine's fonts, whatever the toggle says.
    if cross_os || profile.spoof_font {
        flags.push(format!("--moltskin-font-filter={family}"));
    }
    if cross_os || profile.gpu_spoofing != GpuSpoofMode::NativePassthrough {
        let (vendor, renderer) = match os {
            PlatformType::Linux => {
                ("Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)")
            }
            _ => os.webgl_for_seed(profile.seed, GpuSpoofMode::SeedGenerated),
        };
        let (gpu_vendor, gpu_arch, table) = moltskin_gpu(renderer);
        flags.extend([
            format!("--moltskin-webgl-vendor={vendor}"),
            format!("--moltskin-webgl-renderer={renderer}"),
            format!("--moltskin-webgpu-vendor={gpu_vendor}"),
            format!("--moltskin-webgpu-architecture={gpu_arch}"),
            format!("--moltskin-webgl-profile={table}"),
        ]);
    }
    if os == PlatformType::Windows {
        flags.push(format!("--moltskin-speech-voices={locale}"));
    }
    if cross_os {
        // The host's screen and pixel ratio would contradict the claimed system.
        let (screen, avail) = if os == PlatformType::MacOS {
            ("1512x982x24@2", (1512, 902))
        } else {
            ("1920x1080x24@1", (1920, 1040))
        };
        let (w, h) = crate::launcher::parse_window_size(&profile.window_size).unwrap_or(avail);
        flags.extend([
            format!("--moltskin-screen-metrics={screen}|{}x{}", avail.0, avail.1),
            format!("--window-size={},{}", w.min(avail.0), h.min(avail.1)),
            "--moltskin-device-memory=8".to_string(),
            format!(
                "--user-agent=Mozilla/5.0 ({ua_os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
            ),
        ]);
    }
    if let Some(ip) = exit_ip.filter(|ip| ip.parse::<std::net::IpAddr>().is_ok()) {
        flags.push(format!("--moltskin-webrtc-public-ip={ip}"));
    }
    // Switches go first: `out` ends with the startup URLs.
    flags.append(&mut out);
    Ok((flags, tz))
}

/// Registers a kernel the user installed themselves. Nothing is copied or downloaded.
pub fn add_custom_kernel(path: &Path, name: Option<&str>, engine: Option<KernelEngine>) -> Result<KernelInfo> {
    add_custom_kernel_in(&app_support_dir().join("kernels"), path, name, engine)
}

fn add_custom_kernel_in(
    root: &Path,
    path: &Path,
    name: Option<&str>,
    engine: Option<KernelEngine>,
) -> Result<KernelInfo> {
    let path = if path.extension().is_some_and(|e| e == "app") { path.join(BINARY_SUFFIX) } else { path.to_path_buf() };
    let path = std::path::absolute(&path)?;
    // Stop and crash recovery recognise the browser process by this file name.
    if !path.is_file() || !path.ends_with(BINARY_SUFFIX) {
        bail!("Expected a kernel binary ending in {BINARY_SUFFIX}, got {}", path.display());
    }
    let engine = engine.unwrap_or_else(|| {
        if path.to_string_lossy().to_ascii_lowercase().contains("cloakbrowser") {
            KernelEngine::Cloak
        } else {
            KernelEngine::Adryfish
        }
    });
    let name = match name {
        Some(n) => crate::flows::sanitize_flow_name(n)?,
        None => {
            let version = path
                .ancestors()
                .filter_map(|p| p.file_name()?.to_str())
                .find(|n| version_key(n).len() >= 3)
                .map(|n| version_key(n).iter().map(u32::to_string).collect::<Vec<_>>().join("."))
                .unwrap_or_else(|| "custom".to_string());
            format!("{}-{version}", if engine == KernelEngine::Cloak { "cloak" } else { "custom" })
        }
    };
    let dir = root.join(&name);
    if binary_in(&dir).is_some() {
        bail!("Kernel '{name}' already exists. Pass another --name");
    }
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("bon_kernel.json"),
        serde_json::to_string_pretty(&CustomKernel { path: path.clone(), engine })?,
    )?;
    Ok(KernelInfo { path, version_label: name, engine })
}

#[cfg(not(target_os = "macos"))]
pub fn unquarantine_macos_app(_binary_path: &Path) {}

/// Removes macOS Gatekeeper quarantine attributes (`com.apple.quarantine`) when present on the `.app` bundle.
#[cfg(target_os = "macos")]
pub fn unquarantine_macos_app(binary_path: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    fn has_quarantine_xattr(p: &Path) -> bool {
        unsafe extern "C" {
            fn getxattr(
                path: *const std::ffi::c_char,
                name: *const std::ffi::c_char,
                value: *mut std::ffi::c_void,
                size: usize,
                position: u32,
                options: std::ffi::c_int,
            ) -> isize;
        }
        let Ok(c_path) = CString::new(p.as_os_str().as_bytes()) else {
            return true;
        };
        unsafe {
            getxattr(
                c_path.as_ptr(),
                c"com.apple.quarantine".as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                0,
            ) >= 0
        }
    }

    let target = binary_path
        .ancestors()
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("app"))
        .unwrap_or(binary_path);

    if !has_quarantine_xattr(target) && !has_quarantine_xattr(binary_path) {
        return;
    }
    let _ = command("xattr")
        .args(["-cr", &target.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub fn installable_versions() -> Vec<&'static str> {
    RELEASES.iter().map(|r| r.version).collect()
}

/// `(version, name)` of every release for this system that is not installed yet.
pub fn missing_releases(installed: &[String]) -> Vec<(&'static str, String)> {
    RELEASES.iter().map(|r| (r.version, r.label())).filter(|(_, l)| !installed.contains(l)).collect()
}

/// Downloads a kernel release. `version` is None for the default one.
pub fn install_kernel_blocking(force: bool, version: Option<&str>) -> Result<KernelInfo> {
    let release = match version {
        None => &RELEASES[0],
        Some(v) => RELEASES.iter().find(|r| r.version == v || r.version.split('.').next() == Some(v)).ok_or_else(|| {
            anyhow!("No kernel {v} for this system (available: {})", installable_versions().join(", "))
        })?,
    };
    let label = release.label();
    let existing = if version.is_none() {
        locate_chromium_kernel()
    } else {
        list_kernels().into_iter().find(|k| k.version_label == label)
    };
    if !force && let Some(existing) = existing {
        unquarantine_macos_app(&existing.path);
        return Ok(existing);
    }

    let dest_dir = app_support_dir().join("kernels").join(&label);
    std::fs::create_dir_all(&dest_dir)?;
    let download = dest_dir.join("kernel.download");
    let curl_status = command("curl")
        .args(["-fL", "--retry", "2", "-o"])
        .arg(&download)
        .arg(release.url)
        .status()
        .context("Failed to execute curl to download the kernel")?;
    if !curl_status.success() {
        let _ = std::fs::remove_file(&download);
        bail!("Failed to download the kernel from GitHub releases");
    }
    let unpacked = verify_sha256(&download, release.sha256).and_then(|()| unpack_kernel(&download, &dest_dir, release.engine));
    let _ = std::fs::remove_file(&download);
    unpacked?;

    let path = binary_in(&dest_dir).ok_or_else(|| anyhow!("Kernel installed but binary not found"))?;
    unquarantine_macos_app(&path);
    Ok(KernelInfo { path, version_label: label, engine: release.engine })
}

fn verify_sha256(file: &Path, expected_hex: &str) -> Result<()> {
    use std::io::Read;
    let mut f = std::fs::File::open(file)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let got: String = ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect();
    if got != expected_hex {
        bail!("Kernel download is corrupt or was tampered with: SHA-256 {got}, expected {expected_hex}");
    }
    Ok(())
}

#[cfg(windows)]
fn unpack_kernel(archive: &Path, dest_dir: &Path, _engine: KernelEngine) -> Result<()> {
    if !crate::platform::unzip(archive, dest_dir)? {
        bail!("Failed to extract the kernel. Stop every running profile and try again");
    }
    Ok(())
}

#[cfg(not(windows))]
fn unpack_kernel(archive: &Path, dest_dir: &Path, engine: KernelEngine) -> Result<()> {
    if engine == KernelEngine::Moltskin {
        return unpack_moltskin(archive, dest_dir);
    }
    let mount_point = dest_dir.join("mnt");
    let _ = std::fs::remove_dir_all(&mount_point);
    std::fs::create_dir_all(&mount_point)?;
    let attach_status = command("hdiutil")
        .arg("attach")
        .arg(archive)
        .arg("-mountpoint")
        .arg(&mount_point)
        .args(["-nobrowse", "-readonly", "-quiet"])
        .status()
        .context("Failed to mount adryfish DMG via hdiutil")?;
    if !attach_status.success() {
        bail!("hdiutil attach failed on downloaded DMG");
    }
    let target_app = dest_dir.join("Chromium.app");
    let _ = std::fs::remove_dir_all(&target_app);
    let cp_res = command("cp").arg("-R").arg(mount_point.join("Chromium.app")).arg(&target_app).status();
    let _ = command("hdiutil").arg("detach").arg(&mount_point).args(["-force", "-quiet"]).status();
    let _ = std::fs::remove_dir_all(&mount_point);
    if !cp_res.context("Failed to copy Chromium.app from mounted DMG")?.success() {
        bail!("cp -R Chromium.app failed");
    }
    Ok(())
}

/// The archive holds one `.app`. It is stored as `Chromium.app`, the name every other kernel uses.
#[cfg(not(windows))]
fn unpack_moltskin(archive: &Path, dest_dir: &Path) -> Result<()> {
    let stage = dest_dir.join("unpack");
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage)?;
    let done = (|| {
        if !command("tar").arg("-xzf").arg(archive).arg("-C").arg(&stage).status().context("Failed to run tar")?.success() {
            bail!("Failed to extract the kernel archive");
        }
        let app = std::fs::read_dir(&stage)?
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "app"))
            .ok_or_else(|| anyhow!("The kernel archive holds no .app"))?;
        let target = dest_dir.join("Chromium.app");
        let _ = std::fs::remove_dir_all(&target);
        Ok(std::fs::rename(app, target)?)
    })();
    let _ = std::fs::remove_dir_all(&stage);
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{GpuSpoofMode, PlatformType};

    #[test]
    fn kernels_are_listed_and_pins_hold() {
        let root = std::env::temp_dir().join(format!("bon_kern_{}", rand::random::<u32>()));
        let rel = if cfg!(windows) { "wrap/chrome.exe" } else { "Chromium.app/Contents/MacOS/Chromium" };
        for dir in ["chromium-148.0.7778.215", "chromium-150.0.7871.186", "ext/cloakbrowser-159.0.8154.58"] {
            let bin = root.join(dir).join(rel);
            std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
            std::fs::write(bin, "").unwrap();
        }
        let cloak = add_custom_kernel_in(&root, &root.join("ext/cloakbrowser-159.0.8154.58").join(rel), None, None).unwrap();
        assert_eq!((cloak.version_label.as_str(), cloak.engine), ("cloak-159.0.8154.58", KernelEngine::Cloak));
        assert!(add_custom_kernel_in(&root, Path::new("/bin/ls"), None, None).is_err());

        let kernels = list_kernels_in(&root);
        assert_eq!(kernels.len(), 3);
        let mut p = Profile::new_default("k", PlatformType::MacOS);
        assert!(pick_kernel(Vec::new(), &p).is_err());
        p.kernel = "cloak-159.0.8154.58".to_string();
        assert_eq!(pick_kernel(kernels.clone(), &p).unwrap().engine, KernelEngine::Cloak);
        p.kernel = "chromium-1.2.3".to_string();
        assert!(pick_kernel(kernels.clone(), &p).unwrap_err().to_string().contains("pinned"));
        p.kernel = Profile::KERNEL_LATEST.to_string();
        assert!(pick_kernel(kernels, &p).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cloak_gets_its_own_flag_names() {
        let args = ["--fingerprint=1", "--timezone=Asia/Tokyo", "--accept-lang=ja,en", "--disable-spoofing=gpu"].map(String::from).to_vec();
        let p = Profile::new_default("c", PlatformType::HOST);
        let adapt = |e| adapt_args(e, "x", &p, None, args.clone()).unwrap();
        assert_eq!(adapt(KernelEngine::Adryfish), (args.clone(), None));
        assert_eq!(
            adapt(KernelEngine::Cloak).0,
            ["--fingerprint=1", "--fingerprint-timezone=Asia/Tokyo", "--fingerprint-locale=ja,en", "--accept-lang=ja,en"]
        );
    }

    #[test]
    fn moltskin_flags_are_coherent_with_the_profile() {
        let raw: Vec<String> = [
            "--user-data-dir=/x", "--fingerprint=7", "--fingerprint-platform=windows", "--lang=ja", "--timezone=Asia/Tokyo",
            "--window-size=1920,1080", "--force-webrtc-ip-handling-policy", "--disable-features=OptimizationHints", "https://example.com",
        ].map(String::from).to_vec();
        let other = if PlatformType::HOST == PlatformType::Windows { PlatformType::Linux } else { PlatformType::Windows };
        let mut p = Profile::new_default("m", other);
        p.set_seed(11);
        let (args, tz) = adapt_args(KernelEngine::Moltskin, "moltskin-159.0.8154.113", &p, Some("203.0.113.9"), raw.clone()).unwrap();
        let has = |s: &str| args.iter().any(|a| a == s);
        assert_eq!(tz.as_deref(), Some("Asia/Tokyo"));
        assert!(!args.iter().any(|a| a.starts_with("--fingerprint") || a.starts_with("--timezone")));
        assert!(has("--moltskin-brand-full-version=159.0.8154.113") && has("--moltskin-locale=ja"));
        assert!(has("--window-size=1920,1040") && has("--moltskin-webrtc-public-ip=203.0.113.9"));
        assert!(has("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert_eq!(args.last().unwrap(), "https://example.com");

        // The host's own GPU and screen are real, so a native profile must not get any override.
        let mut native = Profile::new_default("n", PlatformType::HOST);
        native.gpu_spoofing = GpuSpoofMode::NativePassthrough;
        let (args, _) = adapt_args(KernelEngine::Moltskin, "moltskin-159.0.8154.113", &native, None, raw.clone()).unwrap();
        assert!(!args.iter().any(|a| a.contains("webgl") || a.contains("screen-metrics") || a.starts_with("--user-agent")));

        native.set_brand(crate::models::BrowserBrand::Edge);
        assert!(adapt_args(KernelEngine::Moltskin, "moltskin-159.0.8154.113", &native, None, raw).is_err());
        for (seed, want) in [(11, "lovelace"), (2, "ampere"), (5, "gcn-5"), (6, "gen-9"), (0, "gen-12lp"), (8, "xe-lpg")] {
            let (_, renderer) = PlatformType::Windows.webgl_for_seed(seed, GpuSpoofMode::SeedGenerated);
            assert_eq!(moltskin_gpu(renderer).1, want, "{renderer}");
        }
    }

    #[test]
    fn a_wrong_kernel_hash_is_refused() {
        let f = std::env::temp_dir().join(format!("bon_sha_{}", rand::random::<u32>()));
        std::fs::write(&f, b"abc").unwrap();
        assert!(verify_sha256(&f, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").is_ok());
        assert!(verify_sha256(&f, RELEASES[0].sha256).is_err());
        let _ = std::fs::remove_file(&f);
    }
}
