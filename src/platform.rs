//! OS differences shared by the macOS and Windows builds. Windows calls go straight to Win32 through FFI.
use std::path::Path;
use std::process::Command;

/// `Command::new`, except Windows children never flash a console window over the GUI.
pub fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// `file://` URL of a local path (`file:///C:/x` on Windows).
pub fn file_url(path: &Path) -> String {
    let p = path.to_string_lossy();
    if cfg!(windows) {
        format!("file:///{}", p.replace('\\', "/"))
    } else {
        format!("file://{p}")
    }
}

/// `tar.exe` (bsdtar) ships in System32 since Windows 10 1803 and reads and writes zip. The full path
/// matters: Git for Windows puts a GNU tar without zip support earlier in PATH.
#[cfg(any(windows, test))]
fn bsdtar() -> Command {
    #[cfg(windows)]
    let bin = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
        .join(r"System32\tar.exe");
    #[cfg(not(windows))]
    let bin = "/usr/bin/tar";
    command(bin)
}

#[cfg(any(windows, test))]
fn tar_zip_dir(src_dir: &Path, zip_path: &Path) -> std::io::Result<bool> {
    // `--format zip` instead of `-a`: the temp archive name does not have to end in .zip.
    let status = bsdtar().args(["--format", "zip", "-cf"]).arg(zip_path).arg("-C").arg(src_dir).arg(".").status()?;
    Ok(status.success())
}

#[cfg(any(windows, test))]
fn tar_unzip(zip_path: &Path, dest_dir: &Path) -> std::io::Result<bool> {
    let status = bsdtar().arg("-xf").arg(zip_path).arg("-C").arg(dest_dir).status()?;
    Ok(status.success())
}

/// Sums the size column of `tar -tvf`: "-rw-r--r--  0 0 0  1234 Jan  1 00:00 name".
#[cfg(any(windows, test))]
fn tar_zip_total_bytes(zip_path: &Path) -> std::io::Result<Option<u64>> {
    let out = bsdtar().arg("-tvf").arg(zip_path).output()?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.split_whitespace().nth(4)?.parse::<u64>().ok())
        .sum())
}

/// Zips the contents of `src_dir`; `Ok(false)` when the archiver failed.
pub fn zip_dir(src_dir: &Path, zip_path: &Path) -> std::io::Result<bool> {
    #[cfg(windows)]
    return tar_zip_dir(src_dir, zip_path);
    #[cfg(not(windows))]
    Ok(command("/usr/bin/zip").current_dir(src_dir).args(["-r", "-q"]).arg(zip_path).arg(".").status()?.success())
}

/// Extracts a zip over `dest_dir`; `Ok(false)` when the archive is invalid.
pub fn unzip(zip_path: &Path, dest_dir: &Path) -> std::io::Result<bool> {
    #[cfg(windows)]
    return tar_unzip(zip_path, dest_dir);
    #[cfg(not(windows))]
    {
        use std::process::Stdio;
        let status = command("/usr/bin/unzip")
            .args(["-q", "-o"])
            .arg(zip_path)
            .arg("-d")
            .arg(dest_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        Ok(status.success())
    }
}

/// Total unpacked size declared by the zip directory; `None` when the archive is invalid.
pub fn zip_total_bytes(zip_path: &Path) -> std::io::Result<Option<u64>> {
    #[cfg(windows)]
    return tar_zip_total_bytes(zip_path);
    #[cfg(not(windows))]
    {
        let out = command("/usr/bin/unzip").arg("-Zt").arg(zip_path).stdin(std::process::Stdio::null()).output()?;
        Ok(parse_unzip_total_bytes(&String::from_utf8_lossy(&out.stdout)))
    }
}

/// Parses `unzip -Zt` output: "2 files, 1234 bytes uncompressed, 567 bytes compressed: 54.0%".
#[cfg(not(windows))]
fn parse_unzip_total_bytes(out: &str) -> Option<u64> {
    let line = out.lines().find(|l| l.contains(" bytes uncompressed"))?;
    line.split(" bytes uncompressed").next()?.rsplit(' ').next()?.parse().ok()
}

/// The 32-byte key that encrypts saved logins, kept by the operating system for this user.
/// `Ok(None)` when there is none yet and `create` is false.
#[cfg_attr(test, allow(dead_code))]
pub fn vault_key(create: bool) -> anyhow::Result<Option<[u8; 32]>> {
    if let Some(k) = read_vault_key()? {
        return Ok(Some(k));
    }
    if !create {
        return Ok(None);
    }
    store_vault_key(&rand::random())?;
    // Read back: when two processes race, both must end up with the one that was stored.
    read_vault_key()
}

/// Goes through Apple's `security` tool, so a rebuilt or updated BonLogin never triggers a Keychain prompt.
#[cfg(not(windows))]
const VAULT_ITEM: [&str; 4] = ["-s", "com.bonlogin.app.vault", "-a", "vault"];

#[cfg(not(windows))]
#[cfg_attr(test, allow(dead_code))]
fn read_vault_key() -> anyhow::Result<Option<[u8; 32]>> {
    use base64::Engine;
    const NOT_FOUND: i32 = 44;
    let out = command("/usr/bin/security")
        .arg("find-generic-password")
        .args(VAULT_ITEM)
        .arg("-w")
        .stdin(std::process::Stdio::null())
        .output()?;
    if out.status.code() == Some(NOT_FOUND) {
        return Ok(None);
    }
    if !out.status.success() {
        anyhow::bail!("Cannot read the login key from the Keychain: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let raw = base64::engine::general_purpose::STANDARD.decode(out.stdout.trim_ascii())?;
    Ok(Some(raw.try_into().map_err(|_| anyhow::anyhow!("The login key in the Keychain is damaged"))?))
}

#[cfg(not(windows))]
#[cfg_attr(test, allow(dead_code))]
fn store_vault_key(key: &[u8; 32]) -> anyhow::Result<()> {
    use base64::Engine;
    use std::io::Write;
    // Over stdin: other processes can read command-line arguments.
    let mut child = command("/usr/bin/security")
        .arg("-i")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let secret = base64::engine::general_purpose::STANDARD.encode(key);
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "add-generic-password {} -w {secret}", VAULT_ITEM.join(" "))?;
    }
    child.wait()?;
    Ok(())
}

#[cfg(windows)]
fn vault_key_path() -> std::path::PathBuf {
    crate::db::system_app_data_dir().join("vault.key")
}

#[cfg(windows)]
#[cfg_attr(test, allow(dead_code))]
fn read_vault_key() -> anyhow::Result<Option<[u8; 32]>> {
    let sealed = match std::fs::read(vault_key_path()) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let raw = win::dpapi(&sealed, false).ok_or_else(|| anyhow::anyhow!("Windows cannot unlock the login key for this user"))?;
    Ok(Some(raw.try_into().map_err(|_| anyhow::anyhow!("The login key file is damaged"))?))
}

#[cfg(windows)]
#[cfg_attr(test, allow(dead_code))]
fn store_vault_key(key: &[u8; 32]) -> anyhow::Result<()> {
    let sealed = win::dpapi(key, true).ok_or_else(|| anyhow::anyhow!("Windows could not protect the login key"))?;
    let path = vault_key_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // A finished file linked into place: never half-written, and never replaces a key that is already there.
    let tmp = path.with_extension(format!("tmp-{}", rand::random::<u32>()));
    std::fs::write(&tmp, sealed)?;
    let linked = std::fs::hard_link(&tmp, &path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e.into()),
        _ => Ok(()),
    }
}

/// Native open-file dialog. Blocks, so call it off the UI thread. `types` are extensions without the dot.
pub fn choose_file_blocking(prompt: &str, types: &[&str]) -> Option<String> {
    #[cfg(windows)]
    return win::open_file_dialog(prompt, types);
    #[cfg(not(windows))]
    {
        let type_clause = if types.is_empty() {
            String::new()
        } else {
            let quoted: Vec<String> = types.iter().map(|t| format!("\"{t}\"")).collect();
            format!(" of type {{{}}}", quoted.join(", "))
        };
        let script = format!("POSIX path of (choose file with prompt \"{prompt}\"{type_clause})");
        command("/usr/bin/osascript")
            .args(["-e", &script])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

#[cfg(windows)]
pub mod win {
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};

    type Handle = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct MonitorInfo {
        size: u32,
        monitor: Rect,
        work: Rect,
        flags: u32,
    }

    /// `OPENFILENAMEW` from commdlg.h.
    #[repr(C)]
    struct OpenFileNameW {
        struct_size: u32,
        owner: Handle,
        instance: Handle,
        filter: *const u16,
        custom_filter: *mut u16,
        max_cust_filter: u32,
        filter_index: u32,
        file: *mut u16,
        max_file: u32,
        file_title: *mut u16,
        max_file_title: u32,
        initial_dir: *const u16,
        title: *const u16,
        flags: u32,
        file_offset: u16,
        file_extension: u16,
        def_ext: *const u16,
        cust_data: isize,
        hook: *const c_void,
        template_name: *const u16,
        reserved_ptr: *mut c_void,
        reserved: u32,
        flags_ex: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
        fn GetExitCodeProcess(h: Handle, code: *mut u32) -> i32;
        fn TerminateProcess(h: Handle, code: u32) -> i32;
        fn QueryFullProcessImageNameW(h: Handle, flags: u32, buf: *mut u16, len: *mut u32) -> i32;
        fn FreeConsole() -> i32;
        fn GetStdHandle(which: u32) -> Handle;
        fn SetHandleInformation(h: Handle, mask: u32, flags: u32) -> i32;
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }
    #[repr(C)]
    struct DataBlob {
        len: u32,
        data: *mut u8,
    }
    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(input: *const DataBlob, desc: *const u16, entropy: *const DataBlob, reserved: *const c_void, prompt: *const c_void, flags: u32, out: *mut DataBlob) -> i32;
        fn CryptUnprotectData(input: *const DataBlob, desc: *mut *mut u16, entropy: *const DataBlob, reserved: *const c_void, prompt: *const c_void, flags: u32, out: *mut DataBlob) -> i32;
    }

    /// Encrypts (`protect`) or decrypts bytes with the signed-in user's Windows key.
    #[cfg_attr(test, allow(dead_code))]
    pub fn dpapi(bytes: &[u8], protect: bool) -> Option<Vec<u8>> {
        const CRYPTPROTECT_UI_FORBIDDEN: u32 = 1;
        let input = DataBlob { len: bytes.len().try_into().ok()?, data: bytes.as_ptr().cast_mut() };
        let mut out = DataBlob { len: 0, data: std::ptr::null_mut() };
        let none = std::ptr::null();
        // SAFETY: `input` borrows `bytes` for the call and is only read; optional pointers are null.
        let ok = unsafe {
            if protect {
                CryptProtectData(&input, std::ptr::null(), std::ptr::null(), none, none, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            } else {
                CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), none, none, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            }
        };
        if ok == 0 || out.data.is_null() {
            return None;
        }
        // SAFETY: on success Windows returns `len` readable bytes that the caller frees with LocalFree.
        unsafe {
            let copy = std::slice::from_raw_parts(out.data, out.len as usize).to_vec();
            LocalFree(out.data.cast());
            Some(copy)
        }
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn EnumWindows(cb: unsafe extern "system" fn(Handle, isize) -> i32, param: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: Handle, pid: *mut u32) -> u32;
        fn IsWindowVisible(hwnd: Handle) -> i32;
        fn IsIconic(hwnd: Handle) -> i32;
        fn GetWindow(hwnd: Handle, cmd: u32) -> Handle;
        fn PostMessageW(hwnd: Handle, msg: u32, w: usize, l: isize) -> i32;
        fn ShowWindow(hwnd: Handle, cmd: i32) -> i32;
        fn SetForegroundWindow(hwnd: Handle) -> i32;
        fn EnumDisplayMonitors(
            hdc: Handle,
            clip: *const Rect,
            cb: unsafe extern "system" fn(Handle, Handle, *mut Rect, isize) -> i32,
            param: isize,
        ) -> i32;
        fn GetMonitorInfoW(mon: Handle, info: *mut MonitorInfo) -> i32;
    }
    #[link(name = "shcore")]
    unsafe extern "system" {
        fn GetDpiForMonitor(mon: Handle, kind: i32, x: *mut u32, y: *mut u32) -> i32;
    }
    #[link(name = "comdlg32")]
    unsafe extern "system" {
        fn GetOpenFileNameW(ofn: *mut OpenFileNameW) -> i32;
    }

    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    struct Process(Handle);
    impl Process {
        fn open(pid: u32, access: u32) -> Option<Self> {
            if pid == 0 {
                return None;
            }
            let h = unsafe { OpenProcess(access, 0, pid) };
            (!h.is_null()).then_some(Self(h))
        }
    }
    impl Drop for Process {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    pub fn pid_alive(pid: u32) -> bool {
        const STILL_ACTIVE: u32 = 259;
        Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION).is_some_and(|p| {
            let mut code = 0;
            unsafe { GetExitCodeProcess(p.0, &mut code) != 0 && code == STILL_ACTIVE }
        })
    }

    pub fn pid_exe(pid: u32) -> Option<PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        let p = Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(p.0, 0, buf.as_mut_ptr(), &mut len) } != 0;
        ok.then(|| std::ffi::OsString::from_wide(&buf[..len as usize]).into())
    }

    pub fn terminate(pid: u32) {
        if let Some(p) = Process::open(pid, PROCESS_TERMINATE) {
            unsafe { TerminateProcess(p.0, 1) };
        }
    }

    /// Visible, unowned top-level windows of a process, front to back.
    fn main_windows(pid: u32) -> Vec<Handle> {
        unsafe extern "system" fn cb(hwnd: Handle, param: isize) -> i32 {
            const GW_OWNER: u32 = 4;
            // SAFETY: `param` is the `&mut (u32, Vec<Handle>)` that outlives this synchronous EnumWindows call.
            unsafe {
                let (want, out) = &mut *(param as *mut (u32, Vec<Handle>));
                let mut owner_pid = 0;
                GetWindowThreadProcessId(hwnd, &mut owner_pid);
                if owner_pid == *want && IsWindowVisible(hwnd) != 0 && GetWindow(hwnd, GW_OWNER).is_null() {
                    out.push(hwnd);
                }
            }
            1
        }
        let mut state = (pid, Vec::new());
        unsafe { EnumWindows(cb, &raw mut state as isize) };
        state.1
    }

    /// The Windows counterpart of SIGTERM: Chromium flushes cookies and exits once its last window closes.
    pub fn close_windows(pid: u32) {
        const WM_CLOSE: u32 = 0x0010;
        for w in main_windows(pid) {
            unsafe { PostMessageW(w, WM_CLOSE, 0, 0) };
        }
    }

    pub fn raise_windows(pid: u32) {
        const SW_RESTORE: i32 = 9;
        if let Some(&w) = main_windows(pid).first() {
            unsafe {
                if IsIconic(w) != 0 {
                    ShowWindow(w, SW_RESTORE);
                }
                SetForegroundWindow(w);
            }
        }
    }

    /// Chromium holds `<user-data-dir>\lockfile` open for its whole life, sharing it for reading only, and the OS
    /// deletes it on exit. So only asking for write access tells a held file from a leftover one.
    pub fn profile_locked(user_data_dir: &Path) -> bool {
        const ERROR_SHARING_VIOLATION: i32 = 32;
        std::fs::OpenOptions::new()
            .write(true)
            .open(user_data_dir.join("lockfile"))
            .is_err_and(|e| e.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
    }

    /// Work areas `(x, y, w, h)` of every monitor in the DIPs that CDP `Browser.setWindowBounds` expects.
    /// shortcut: each origin is divided by its own monitor's scale, fix if tiling lands off on mixed-DPI desks.
    pub fn display_rects() -> Vec<(i32, i32, i32, i32)> {
        unsafe extern "system" fn cb(mon: Handle, _: Handle, _: *mut Rect, param: isize) -> i32 {
            // SAFETY: `param` is the `&mut Vec` that outlives this synchronous EnumDisplayMonitors call.
            unsafe {
                let out = &mut *(param as *mut Vec<(bool, (i32, i32, i32, i32))>);
                let mut info = MonitorInfo {
                    size: size_of::<MonitorInfo>() as u32,
                    monitor: Rect::default(),
                    work: Rect::default(),
                    flags: 0,
                };
                if GetMonitorInfoW(mon, &mut info) != 0 {
                    let (mut dx, mut dy) = (96, 96);
                    GetDpiForMonitor(mon, 0, &mut dx, &mut dy);
                    let dip = |v: i32| (f64::from(v) * 96.0 / f64::from(dx.max(1))).round() as i32;
                    let r = info.work;
                    let rect = (dip(r.left), dip(r.top), dip(r.right - r.left), dip(r.bottom - r.top));
                    out.push((info.flags & 1 == 0, rect));
                }
            }
            1
        }
        let mut out: Vec<(bool, (i32, i32, i32, i32))> = Vec::new();
        unsafe { EnumDisplayMonitors(std::ptr::null_mut(), std::ptr::null(), cb, &raw mut out as isize) };
        out.sort_by_key(|(secondary, _)| *secondary);
        out.into_iter().map(|(_, r)| r).collect()
    }

    /// Keeps background children (the profile supervisor, its browser) from inheriting this process's pipes:
    /// a caller reading our output to the end would otherwise wait until the browser closes.
    pub fn keep_std_handles_private() {
        const HANDLE_FLAG_INHERIT: u32 = 1;
        // STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE. A missing handle only makes the call fail.
        for which in [-10i32, -11, -12] {
            unsafe { SetHandleInformation(GetStdHandle(which as u32), HANDLE_FLAG_INHERIT, 0) };
        }
    }

    /// Closes the console Explorer opened just for this process; a terminal the user started from is left alone.
    pub fn hide_own_console() {
        let mut pids = [0u32; 2];
        unsafe {
            if GetConsoleProcessList(pids.as_mut_ptr(), 2) == 1 {
                FreeConsole();
            }
        }
    }

    pub fn open_file_dialog(title: &str, types: &[&str]) -> Option<String> {
        const OFN_NOCHANGEDIR: u32 = 0x8;
        const OFN_PATHMUSTEXIST: u32 = 0x800;
        const OFN_FILEMUSTEXIST: u32 = 0x1000;
        const OFN_EXPLORER: u32 = 0x8_0000;
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let patterns = types.iter().map(|t| format!("*.{t}")).collect::<Vec<_>>().join(";");
        let filter = if types.is_empty() {
            wide("All files\0*.*\0")
        } else {
            wide(&format!("{patterns}\0{patterns}\0All files\0*.*\0"))
        };
        let title = wide(title);
        let mut file = vec![0u16; 4096];
        // SAFETY: every field may be zero/null, and the buffers set below outlive the blocking call.
        let mut ofn: OpenFileNameW = unsafe { std::mem::zeroed() };
        ofn.struct_size = size_of::<OpenFileNameW>() as u32;
        ofn.filter = filter.as_ptr();
        ofn.file = file.as_mut_ptr();
        ofn.max_file = file.len() as u32;
        ofn.title = title.as_ptr();
        ofn.flags = OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_EXPLORER;
        if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
            return None;
        }
        let len = file.iter().position(|&c| c == 0)?;
        String::from_utf16(&file[..len]).ok().filter(|s| !s.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(windows))]
    fn unzip_totals_are_parsed() {
        assert_eq!(
            parse_unzip_total_bytes("1 file, 100000 bytes uncompressed, 114 bytes compressed:  99.9%\n"),
            Some(100_000)
        );
        assert_eq!(parse_unzip_total_bytes("garbage"), None);
    }

    /// The bsdtar path is what Windows uses; macOS ships the same tool, so it is covered on both.
    #[cfg(windows)]
    #[test]
    fn profile_lock_is_seen_while_chromium_shares_it_for_reading() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("bon_lock_{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!win::profile_locked(&dir));
        // Same access and sharing as Chromium's ProcessSingleton: write, FILE_SHARE_READ.
        let held = std::fs::OpenOptions::new().write(true).create(true).share_mode(1).open(dir.join("lockfile")).unwrap();
        assert!(win::profile_locked(&dir));
        drop(held);
        assert!(!win::profile_locked(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bsdtar_and_native_zip_round_trip() {
        let dir = std::env::temp_dir().join(format!("bon_plat_{}", rand::random::<u32>()));
        std::fs::create_dir_all(dir.join("src/sub dir")).unwrap();
        std::fs::write(dir.join("src/a.bin"), vec![7u8; 100_000]).unwrap();
        std::fs::write(dir.join("src/sub dir/b.txt"), "hi").unwrap();
        type Zip = fn(&Path, &Path) -> std::io::Result<bool>;
        type Total = fn(&Path) -> std::io::Result<Option<u64>>;
        for (i, (z, u, t)) in [
            (tar_zip_dir as Zip, tar_unzip as Zip, tar_zip_total_bytes as Total),
            (zip_dir as Zip, unzip as Zip, zip_total_bytes as Total),
        ]
        .into_iter()
        .enumerate()
        {
            let zip = dir.join(format!("{i}.zip"));
            let out = dir.join(format!("out{i}"));
            std::fs::create_dir_all(&out).unwrap();
            assert!(z(&dir.join("src"), &zip).unwrap());
            assert!(std::fs::read(&zip).unwrap().starts_with(b"PK"));
            assert_eq!(t(&zip).unwrap(), Some(100_002));
            assert!(u(&zip, &out).unwrap());
            assert_eq!(std::fs::read_to_string(out.join("sub dir/b.txt")).unwrap(), "hi");
        }
        std::fs::write(dir.join("bad.zip"), "nope").unwrap();
        assert!(!tar_unzip(&dir.join("bad.zip"), &dir).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
