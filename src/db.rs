use crate::models::{
    BrowserBrand, BrowserExtension, GeoInfo, GpuSpoofMode, IpPolicy, PlatformType, Profile,
    TrustStage,
    ProxyConfig, ProxyProtocol, SavedProxy, unix_now,
};
use anyhow::Context as _;
use rusqlite::{Connection, params};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const WORKSPACE_SUBDIRS: &[&str] = &[
    "profiles",
    "kernels",
    "states",
    "screenshots",
    "extensions",
    "backups",
    "flows",
    "downloads",
    "templates",
];

pub fn ensure_workspace_subdirs(dir: &Path) {
    for sub in WORKSPACE_SUBDIRS {
        let _ = std::fs::create_dir_all(dir.join(sub));
    }
}

pub fn system_app_data_dir() -> PathBuf {
    // Local, not Roaming, AppData on Windows: browser profiles are gigabytes. Same folder as before on macOS.
    dirs::data_local_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join("Library/Application Support")))
        .unwrap_or_else(std::env::temp_dir)
        .join("com.bonlogin.app")
}

static APP_DATA_DIR: LazyLock<PathBuf> = LazyLock::new(|| {
    if let Ok(custom) = std::env::var("BONLOGIN_DATA_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            let dir = PathBuf::from(trimmed);
            ensure_workspace_subdirs(&dir);
            return dir;
        }
    }
    #[cfg(test)]
    let dir = {
        extern "C" fn cleanup_test_dir() {
            let p = std::env::temp_dir().join(format!("bonlogin-test-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(p);
        }
        unsafe extern "C" {
            fn atexit(cb: extern "C" fn()) -> std::ffi::c_int;
        }
        unsafe {
            let _ = atexit(cleanup_test_dir);
        }
        std::env::temp_dir().join(format!("bonlogin-test-{}", std::process::id()))
    };
    #[cfg(not(test))]
    let dir = system_app_data_dir();
    ensure_workspace_subdirs(&dir);
    dir
});

pub fn default_workspace_root() -> PathBuf {
    APP_DATA_DIR.clone()
}

pub fn app_data_dir() -> anyhow::Result<PathBuf> {
    Ok(default_workspace_root())
}

pub fn export_dir_for_root(root_dir: &Path) -> PathBuf {
    #[cfg(test)]
    let dir = root_dir.join("backups");
    #[cfg(not(test))]
    let dir = if root_dir == system_app_data_dir() {
        dirs::download_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join("Downloads")))
            .unwrap_or_else(|| APP_DATA_DIR.join("backups"))
    } else {
        root_dir.join("backups")
    };
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub fn read_saved_cookies_in(root_dir: &Path, short_id: &str) -> Option<String> {
    if short_id.is_empty() {
        return None;
    }
    let pre_path = crate::cookies::prelaunch_cookies_path_in(root_dir, short_id);
    if let Ok(s) = std::fs::read_to_string(&pre_path)
        && !s.trim().is_empty()
    {
        return Some(s);
    }
    let state_path = crate::cookies::state_cookies_path_in(root_dir, short_id);
    std::fs::read_to_string(&state_path)
        .ok()
        .filter(|s| !s.trim().is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SavedWindowBounds {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    #[serde(default)]
    pub maximized: bool,
}

impl SavedWindowBounds {
    pub fn validated(self) -> Option<Self> {
        if !self.x.is_finite()
            || !self.y.is_finite()
            || !self.width.is_finite()
            || !self.height.is_finite()
            || self.width < 400.0
            || self.height < 300.0
            || !(-4000.0..=8000.0).contains(&self.x)
            || !(-2000.0..=6000.0).contains(&self.y)
        {
            return None;
        }
        Some(Self {
            x: self.x,
            y: self.y,
            width: self.width.clamp(980.0, 6000.0),
            height: self.height.clamp(620.0, 4000.0),
            maximized: self.maximized,
        })
    }
}

pub fn load_window_bounds_in(root_dir: &Path) -> Option<SavedWindowBounds> {
    let raw = std::fs::read_to_string(root_dir.join("window_bounds.json")).ok()?;
    serde_json::from_str::<SavedWindowBounds>(&raw)
        .ok()
        .and_then(SavedWindowBounds::validated)
}

pub fn save_window_bounds_in(root_dir: &Path, bounds: SavedWindowBounds) -> anyhow::Result<()> {
    let Some(valid) = bounds.validated() else {
        return Ok(());
    };
    let _ = std::fs::create_dir_all(root_dir);
    let target = root_dir.join("window_bounds.json");
    let tmp = root_dir.join(format!(
        ".window_bounds.{}.{}.tmp",
        std::process::id(),
        unix_now()
    ));
    let json = serde_json::to_vec(&valid)?;
    {
        use std::io::Write as _;
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(&json)?;
        let _ = file.sync_all();
    }
    std::fs::rename(&tmp, &target)?;
    Ok(())
}

fn apply_fast_pragmas(conn: &Connection) {
    let _ = conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA temp_store = MEMORY;
         PRAGMA mmap_size = 67108864;
         PRAGMA cache_size = -16000;",
    );
}

pub struct Database {
    conn: Connection,
    root_dir: PathBuf,
    temp_owned: bool,
}

impl Drop for Database {
    fn drop(&mut self) {
        if self.temp_owned && self.root_dir.exists() {
            let _ = std::fs::remove_dir_all(&self.root_dir);
        }
    }
}

#[cfg(test)]
pub type Workspace = Database;

/// Shown by every UI and CLI export: the files carry proxy passwords and TOTP secrets in plain text.
pub const EXPORT_SECRETS_WARNING: &str =
    "Contains proxy passwords and 2FA (TOTP) secrets in plain text - do not share it";

/// `query_profiles_sql` reads these by position, so every profile query must share this one column list.
const PROFILE_SELECT: &str = "SELECT
    id, name, group_tag, seed, os_platform, os_version,
    brand, brand_version, hardware_concurrency, gpu_spoofing,
    proxy_protocol, proxy_host, proxy_port, proxy_username, proxy_password,
    geo_ip, geo_country, geo_timezone, geo_locale, geo_accept_lang,
    startup_url, notes, created_at, last_launched_at,
    spoof_canvas, spoof_audio, spoof_font, spoof_client_rects,
    window_size, custom_timezone, custom_locale, geo_latency_ms,
    tags, totp_secret, deleted_at, proxy_change_ip_url,
    ip_policy, geo_quality, trust_stage, seeded_at,
    kernel, home_country, restore_tabs
 FROM profiles";

impl Database {
    pub fn open_default() -> anyhow::Result<Self> {
        Self::open_at(app_data_dir()?)
    }

    pub fn open_at(root_dir: impl Into<PathBuf>) -> anyhow::Result<Self> {
        let root_dir = root_dir.into();
        ensure_workspace_subdirs(&root_dir);
        let db_path = root_dir.join("bonlogin.sqlite3");
        let conn = Connection::open(db_path)?;
        apply_fast_pragmas(&conn);
        let db = Self {
            conn,
            root_dir,
            temp_owned: false,
        };
        db.init_schema()?;
        Ok(db)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> anyhow::Result<Self> {
        let root_dir = std::env::temp_dir().join(format!(
            "bonlogin-mem-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let conn = Connection::open_in_memory()?;
        apply_fast_pragmas(&conn);
        let db = Self {
            conn,
            root_dir,
            temp_owned: true,
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }


    pub fn profile_user_data_dir(&self, profile_id: &str) -> anyhow::Result<PathBuf> {
        crate::launcher::profile_user_data_dir_in(&self.root_dir, profile_id)
    }

    pub fn profile_download_dir(&self, short_id: &str) -> PathBuf {
        crate::launcher::profile_download_dir_in(&self.root_dir, short_id)
    }

    pub fn states_dir(&self) -> PathBuf {
        self.root_dir.join("states")
    }


    pub fn backups_dir(&self) -> PathBuf {
        let d = if self.temp_owned {
            self.root_dir.join("backups")
        } else {
            export_dir_for_root(&self.root_dir)
        };
        let _ = std::fs::create_dir_all(&d);
        d
    }

    pub fn read_prelaunch_cookies(&self, short_id: &str) -> String {
        crate::launcher::read_prelaunch_cookies_in(&self.root_dir, short_id)
    }

    pub fn read_saved_cookies(&self, short_id: &str) -> Option<String> {
        read_saved_cookies_in(&self.root_dir, short_id)
    }

    pub fn save_prelaunch_cookies(&self, short_id: &str, raw: &str) -> anyhow::Result<()> {
        crate::launcher::save_prelaunch_cookies_in(&self.root_dir, short_id, raw)
    }

    pub fn read_bookmarks(&self, profile: &Profile) -> Vec<(String, String)> {
        crate::launcher::read_profile_bookmarks_in(&self.root_dir, profile)
    }

    pub fn write_bookmarks_checked(
        &self,
        profile: &Profile,
        items: &[(String, String)],
    ) -> anyhow::Result<()> {
        crate::launcher::write_profile_bookmarks_checked_in(&self.root_dir, profile, items)
    }

    pub fn save_profile_bundle(
        &self,
        profile: &Profile,
        cookies_raw: Option<&str>,
        bookmarks: Option<&[(String, String)]>,
    ) -> anyhow::Result<Option<crate::launcher::NormalizedCookieBundle>> {
        let normalized_cookies = match cookies_raw {
            None => None,
            Some(raw) if raw.trim().is_empty() => None,
            Some(raw) => Some(crate::launcher::parse_and_normalize_cookies(
                raw,
                Some(&profile.startup_url),
            )?),
        };

        let is_live = self.probe_live_runtime(&profile.id).is_some();
        if let Some(bms) = bookmarks {
            let existing = self.read_bookmarks(profile);
            if is_live && bms != existing.as_slice() {
                anyhow::bail!(
                    "Stop running browser '{}' before editing disk Bookmarks so Chromium does not overwrite them on exit",
                    profile.name
                );
            }
        }

        self.upsert_profile(profile)?;
        if cookies_raw.is_some() {
            let payload_to_save = normalized_cookies
                .as_ref()
                .map(|b| b.to_state_json_pretty())
                .unwrap_or_default();
            self.save_prelaunch_cookies(&profile.short_id(), &payload_to_save)?;
        }
        if let Some(bms) = bookmarks
            && !is_live
        {
            let user_data_dir = self.profile_user_data_dir(&profile.id)?;
            crate::launcher::write_profile_bookmarks_items(&user_data_dir, bms)
                .context("Profile saved, but Bookmarks were not written")?;
        }
        Ok(normalized_cookies)
    }

    pub fn probe_live_runtime(&self, profile_id: &str) -> Option<crate::models::RuntimeInfo> {
        crate::launcher::probe_live_runtime_in(&self.root_dir, profile_id)
    }

    pub fn stop_external_runtime(&self, profile_id: &str, short_id: &str) -> bool {
        crate::launcher::stop_external_runtime_in(&self.root_dir, profile_id, short_id)
    }

    pub fn clean_profile_cache(&self, profile_id: &str) -> anyhow::Result<(u64, u64)> {
        crate::launcher::clean_profile_cache_in(&self.root_dir, profile_id)
    }

    pub fn wipe_profile_data(&self, profile_id: &str) -> anyhow::Result<()> {
        crate::launcher::wipe_profile_data_in(&self.root_dir, profile_id)
    }

    pub fn export_profile_archive_zip(&self, profile: &Profile) -> anyhow::Result<PathBuf> {
        crate::launcher::export_profile_archive_zip_in(
            &self.root_dir,
            &self.backups_dir(),
            profile,
        )
    }

    /// Ids of active and trashed profiles, so an import never reuses one.
    pub fn all_profile_ids(&self) -> anyhow::Result<HashSet<String>> {
        Ok(self
            .list_profiles()?
            .into_iter()
            .chain(self.list_trashed_profiles()?)
            .map(|p| p.id)
            .collect())
    }

    pub fn import_profile_archive_zip(&self, zip_path: &Path) -> anyhow::Result<Profile> {
        let existing_ids = self.all_profile_ids()?;
        let restored = crate::launcher::import_profile_archive_zip_in(
            &self.root_dir,
            zip_path,
            &existing_ids,
        )?;
        self.upsert_profile(&restored)?;
        Ok(restored)
    }

    pub fn flow_file_path(&self, name: &str) -> anyhow::Result<PathBuf> {
        crate::flows::flow_file_path_in(&self.root_dir, name)
    }

    pub fn history_flow_path(&self, short_id: &str) -> PathBuf {
        crate::flows::history_flow_path_in(&self.root_dir, short_id)
    }

    pub fn clear_flow_session_cache(&self, short_id: &str) {
        crate::flows::clear_flow_session_cache_in(&self.root_dir, short_id);
    }

    pub fn list_flows(&self) -> Vec<crate::flows::AgentFlow> {
        crate::flows::list_saved_flows_in(&self.root_dir)
    }

    pub fn mutate_flow_step(
        &self,
        flow_raw: &str,
        step_idx: usize,
        action: &str,
    ) -> anyhow::Result<crate::flows::AgentFlow> {
        crate::flows::mutate_flow_step_in(&self.root_dir, flow_raw, step_idx, action)
    }

    pub fn add_flow_step(
        &self,
        flow_raw: &str,
        at: Option<usize>,
        step: crate::flows::FlowStep,
    ) -> anyhow::Result<crate::flows::AgentFlow> {
        crate::flows::add_flow_step_in(&self.root_dir, flow_raw, at, step)
    }

    pub fn save_history_as_flow(
        &self,
        flow_raw: &str,
        profile: &Profile,
        var_pairs: &[(String, String)],
    ) -> anyhow::Result<crate::flows::AgentFlow> {
        crate::flows::save_profile_history_as_flow_in(&self.root_dir, flow_raw, profile, var_pairs)
    }

    pub fn delete_flow(&self, flow_raw: &str) -> anyhow::Result<bool> {
        let path = self.flow_file_path(flow_raw)?;
        let existed = path.is_file();
        if existed {
            std::fs::remove_file(&path)?;
        }
        Ok(existed)
    }


    pub fn clone_profiles(
        &self,
        src: &Profile,
        count: usize,
        custom_prefix: Option<&str>,
    ) -> anyhow::Result<Vec<Profile>> {
        let count = count.max(1);
        let src_sid = src.short_id();
        let prefix_opt = custom_prefix.map(str::trim).filter(|s| !s.is_empty());
        let mut created = Vec::with_capacity(count);
        self.with_transaction(|db| {
            for i in 1..=count {
                let mut c = src.cloned_with_new_seed();
                if let Some(prefix) = prefix_opt {
                    c.name = if count == 1 {
                        prefix.to_string()
                    } else {
                        format!("{prefix}-{i:02}")
                    };
                } else if count > 1 {
                    c.name = format!("{} (Copy {i})", src.name);
                }
                db.upsert_profile(&c)?;
                created.push(c);
            }
            Ok(())
        })?;
        let states = self.states_dir();
        let src_cookie = crate::cookies::prelaunch_cookies_path_in(&self.root_dir, &src_sid);
        let fallback_cookie = crate::cookies::state_cookies_path_in(&self.root_dir, &src_sid);
        let cookie_src = if src_cookie.is_file() {
            Some(src_cookie)
        } else if fallback_cookie.is_file() {
            Some(fallback_cookie)
        } else {
            None
        };
        if let Some(cs) = cookie_src {
            let _ = std::fs::create_dir_all(&states);
            for c in &created {
                let dst = crate::cookies::prelaunch_cookies_path_in(&self.root_dir, &c.short_id());
                let _ = crate::extensions::clonefile_or_copy(&cs, &dst);
            }
        }
        let src_bms = self.read_bookmarks(src);
        if !src_bms.is_empty() {
            for c in &created {
                if let Ok(user_data_dir) = self.profile_user_data_dir(&c.id) {
                    let _ = crate::launcher::write_profile_bookmarks_items(&user_data_dir, &src_bms);
                }
            }
        }
        Ok(created)
    }

    pub fn with_transaction<T>(&self, f: impl FnOnce(&Self) -> anyhow::Result<T>) -> anyhow::Result<T> {
        self.conn.execute_batch("SAVEPOINT bon_batch")?;
        match f(self) {
            Ok(val) => {
                self.conn.execute_batch("RELEASE SAVEPOINT bon_batch")?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK TO SAVEPOINT bon_batch; RELEASE SAVEPOINT bon_batch");
                Err(err)
            }
        }
    }

    fn init_schema(&self) -> anyhow::Result<()> {
        const SCHEMA_VERSION: i32 = 1;
        let current_version: i32 = self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap_or(0);
        if current_version == SCHEMA_VERSION {
            self.ensure_ip_quality_schema()?;
            return Ok(());
        }

        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS profiles (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                group_tag TEXT NOT NULL,
                seed INTEGER NOT NULL,
                os_platform TEXT NOT NULL,
                os_version TEXT NOT NULL,
                brand TEXT NOT NULL,
                brand_version TEXT NOT NULL,
                hardware_concurrency INTEGER NOT NULL,
                gpu_spoofing TEXT NOT NULL,
                spoof_canvas INTEGER NOT NULL DEFAULT 1,
                spoof_audio INTEGER NOT NULL DEFAULT 1,
                spoof_font INTEGER NOT NULL DEFAULT 1,
                spoof_client_rects INTEGER NOT NULL DEFAULT 1,
                window_size TEXT NOT NULL DEFAULT '1440,900',
                custom_timezone TEXT,
                custom_locale TEXT,
                proxy_protocol TEXT,
                proxy_host TEXT,
                proxy_port INTEGER,
                proxy_username TEXT,
                proxy_password TEXT,
                geo_ip TEXT,
                geo_country TEXT,
                geo_timezone TEXT,
                geo_locale TEXT,
                geo_accept_lang TEXT,
                geo_latency_ms INTEGER,
                startup_url TEXT NOT NULL,
                notes TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_launched_at INTEGER,
                tags TEXT NOT NULL DEFAULT '',
                totp_secret TEXT NOT NULL DEFAULT '',
                deleted_at INTEGER,
                proxy_change_ip_url TEXT
            );
            CREATE TABLE IF NOT EXISTS proxies (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                group_tag TEXT NOT NULL,
                protocol TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                username TEXT,
                password TEXT,
                geo_ip TEXT,
                geo_country TEXT,
                geo_timezone TEXT,
                geo_locale TEXT,
                geo_accept_lang TEXT,
                geo_latency_ms INTEGER,
                last_error TEXT,
                created_at INTEGER NOT NULL,
                expired_at INTEGER,
                change_ip_url TEXT
            );
            CREATE TABLE IF NOT EXISTS profile_groups (
                name TEXT PRIMARY KEY COLLATE NOCASE,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS proxy_tags (
                name TEXT PRIMARY KEY COLLATE NOCASE,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS extensions (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                icon_label TEXT NOT NULL,
                icon_bg INTEGER NOT NULL,
                is_default INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 0,
                source_url TEXT NOT NULL DEFAULT '',
                folder_path TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_profiles_created_at ON profiles(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_profiles_active_created ON profiles(deleted_at, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_profiles_group_tag ON profiles(group_tag COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS idx_proxies_created_at ON proxies(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_proxies_group_tag ON proxies(group_tag COLLATE NOCASE);
            INSERT OR IGNORE INTO profile_groups (name, created_at)
                SELECT DISTINCT TRIM(group_tag), created_at FROM profiles WHERE TRIM(group_tag) != '';
            INSERT OR IGNORE INTO proxy_tags (name, created_at)
                SELECT DISTINCT TRIM(group_tag), created_at FROM proxies WHERE TRIM(group_tag) != '';",
        )?;

        for alter in [
            "ALTER TABLE profiles ADD COLUMN spoof_canvas INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE profiles ADD COLUMN spoof_audio INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE profiles ADD COLUMN spoof_font INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE profiles ADD COLUMN spoof_client_rects INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE profiles ADD COLUMN window_size TEXT NOT NULL DEFAULT '1440,900'",
            "ALTER TABLE profiles ADD COLUMN custom_timezone TEXT",
            "ALTER TABLE profiles ADD COLUMN custom_locale TEXT",
            "ALTER TABLE profiles ADD COLUMN geo_latency_ms INTEGER",
            "ALTER TABLE profiles ADD COLUMN tags TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE profiles ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE profiles ADD COLUMN deleted_at INTEGER",
            "ALTER TABLE proxies ADD COLUMN expired_at INTEGER",
            "ALTER TABLE profiles ADD COLUMN proxy_change_ip_url TEXT",
            "ALTER TABLE proxies ADD COLUMN change_ip_url TEXT",
        ] {
            self.add_column_idempotent(alter)?;
        }

        let default_extensions: &[(&str, &str, &str, i64, &str, i64)] = &[
            (
                "ublock-origin-lite",
                "uBlock Origin Lite",
                "🛡️",
                0xDC2626,
                "ddkjiahejlhfcafbddmgiahcphecmpfh",
                1,
            ),
            (
                "authenticator-2fa",
                "Authenticator (2FA)",
                "🔐",
                0x2563EB,
                "bhghoamapcdpbohphigoooaddinpkbai",
                2,
            ),
            (
                "cookie-editor",
                "Cookie-Editor",
                "🍪",
                0xD97706,
                "hlkenndednhfkekhgcdicdfddnkalmdm",
                3,
            ),
            (
                "bitwarden",
                "Bitwarden",
                "🔑",
                0x1D4ED8,
                "nngceckbapebfimnlniiiahkandclblb",
                4,
            ),
            (
                "violentmonkey",
                "Violentmonkey",
                "🐒",
                0xEA580C,
                "https://github.com/violentmonkey/violentmonkey/releases/download/v2.50.0/Violentmonkey-mv3-v2.50.0.zip",
                5,
            ),
            (
                "capsolver",
                "CapSolver",
                "🤖",
                0x10B981,
                "pgojnojmmhpofjgdmaebadhbocahppod",
                6,
            ),
            (
                "simple-translate",
                "Simple Translate",
                "🌐",
                0x0284C7,
                "ibplnjkanclpjokhdolnendpplpjiace",
                7,
            ),
            (
                "metamask",
                "MetaMask",
                "🦊",
                0xEA580C,
                "nkbihfbeogaeaoehlefnkodbefgpgknn",
                8,
            ),
            (
                "rabby-wallet",
                "Rabby Wallet",
                "🐰",
                0x4F46E5,
                "acmacodkjbdgmoleebolmdjonilkdbch",
                9,
            ),
            (
                "phantom",
                "Phantom",
                "👻",
                0x7C3AED,
                "bfnaelmomeimhlpmgjnjophhpkkoljpa",
                10,
            ),
            (
                "okx-wallet",
                "OKX Wallet",
                "⬛",
                0x1E293B,
                "mcohilncbfahbmgdjkbpemcciiolgcge",
                11,
            ),
            (
                "cookie-token-grabber",
                "Cookie & Token Grabber",
                "📋",
                0x0D9488,
                "",
                12,
            ),
            (
                "ip-status-badge",
                "Proxy / IP Status Badge",
                "📡",
                0x0891B2,
                "",
                13,
            ),
            (
                "coordinates",
                "Coordinates Helper",
                "🎯",
                0x3B82F6,
                "",
                14,
            ),
        ];
        self.conn.execute_batch("SAVEPOINT bon_init_exts;")?;
        for &(id, name, icon_label, icon_bg, source_url, order) in default_extensions {
            self.conn.execute(
                "INSERT OR IGNORE INTO extensions (id, name, icon_label, icon_bg, is_default, enabled, source_url, folder_path, created_at)
                 VALUES (?1, ?2, ?3, ?4, 1, 0, ?5, '', ?6)",
                params![id, name, icon_label, icon_bg, source_url, order],
            )?;
        }
        self.conn.execute_batch("RELEASE SAVEPOINT bon_init_exts; PRAGMA user_version = 1;")?;
        self.ensure_ip_quality_schema()?;

        Ok(())
    }

    /// Only "column already exists" is ignored: any other failure (e.g. SQLITE_BUSY from another
    /// process) must abort before `user_version` is bumped, or the column is never added.
    fn add_column_idempotent(&self, alter: &str) -> anyhow::Result<()> {
        match self.conn.execute(alter, []) {
            Err(e) if !e.to_string().contains("duplicate column name") => {
                Err(anyhow::Error::new(e).context(format!("Migration failed: {alter}")))
            }
            _ => Ok(()),
        }
    }

    fn ensure_ip_quality_schema(&self) -> anyhow::Result<()> {
        for alter in [
            "ALTER TABLE profiles ADD COLUMN ip_policy TEXT NOT NULL DEFAULT 'any'",
            "ALTER TABLE profiles ADD COLUMN geo_quality TEXT",
            "ALTER TABLE proxies ADD COLUMN geo_quality TEXT",
            "ALTER TABLE profiles ADD COLUMN trust_stage TEXT NOT NULL DEFAULT 'new'",
            "ALTER TABLE profiles ADD COLUMN seeded_at INTEGER",
        ] {
            self.add_column_idempotent(alter)?;
        }
        self.ensure_pin_schema()?;
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schedules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow TEXT NOT NULL,
                target TEXT NOT NULL,
                spec TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                next_run_at INTEGER NOT NULL,
                last_run_at INTEGER,
                last_status TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS ip_reputation (
                ip TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                checked_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS profile_activity (
                profile_id TEXT NOT NULL,
                day TEXT NOT NULL,
                attention_seconds INTEGER NOT NULL,
                sessions INTEGER NOT NULL,
                PRIMARY KEY (profile_id, day)
            );
            CREATE TABLE IF NOT EXISTS profile_accounts (
                profile_id TEXT NOT NULL,
                site TEXT NOT NULL,
                username TEXT NOT NULL,
                secret TEXT NOT NULL,
                PRIMARY KEY (profile_id, site, username)
            );",
        )?;
        Ok(())
    }

    fn ensure_pin_schema(&self) -> anyhow::Result<()> {
        if self.conn.prepare("SELECT kernel, home_country, restore_tabs FROM profiles LIMIT 0").is_ok() {
            return Ok(());
        }
        // One transaction: accounts with history keep the kernel and country they already show to websites,
        // and a crash between the two steps would lose that forever.
        self.conn.execute_batch("SAVEPOINT bon_pins;")?;
        let migrated = (|| -> anyhow::Result<()> {
            for alter in [
                "ALTER TABLE profiles ADD COLUMN kernel TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE profiles ADD COLUMN home_country TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE profiles ADD COLUMN restore_tabs INTEGER NOT NULL DEFAULT 0",
            ] {
                self.add_column_idempotent(alter)?;
            }
            if let Some(k) = crate::kernel::list_kernels().into_iter().next() {
                self.conn.execute(
                    "UPDATE profiles SET kernel = ?1 WHERE last_launched_at IS NOT NULL",
                    [k.version_label],
                )?;
            }
            self.conn.execute(
                "UPDATE profiles SET home_country = geo_country
                 WHERE last_launched_at IS NOT NULL AND proxy_host IS NOT NULL AND LENGTH(geo_country) = 2",
                [],
            )?;
            Ok(())
        })();
        self.conn.execute_batch(if migrated.is_ok() {
            "RELEASE SAVEPOINT bon_pins;"
        } else {
            "ROLLBACK TO SAVEPOINT bon_pins; RELEASE SAVEPOINT bon_pins;"
        })?;
        migrated
    }

    /// Remembers what a successful launch showed to websites. Values the user or an earlier launch set stay.
    pub fn pin_after_launch(
        &self,
        profile_id: &str,
        kernel: Option<&str>,
        country: Option<&str>,
    ) -> anyhow::Result<()> {
        if let Some(k) = kernel {
            self.conn.execute(
                "UPDATE profiles SET kernel = ?1 WHERE id = ?2 AND kernel IN ('', 'latest')",
                params![k, profile_id],
            )?;
        }
        if let Some(c) = country.filter(|c| c.len() == 2) {
            self.conn.execute(
                "UPDATE profiles SET home_country = ?1 WHERE id = ?2 AND home_country IN ('', 'auto')",
                params![c.to_ascii_uppercase(), profile_id],
            )?;
        }
        Ok(())
    }

    fn template_path(&self, name: &str) -> anyhow::Result<PathBuf> {
        let clean = crate::flows::sanitize_flow_name(name)?;
        Ok(self.root_dir.join("templates").join(format!("{clean}.json")))
    }

    pub fn list_templates(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.root_dir.join("templates"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| Some(e.file_name().to_str()?.strip_suffix(".json")?.to_string()))
            .filter(|n| !n.starts_with('.'))
            .collect();
        names.sort();
        names
    }

    pub fn save_template(&self, name: &str, profile: &Profile) -> anyhow::Result<String> {
        let path = self.template_path(name)?;
        let json = serde_json::to_string_pretty(&profile.as_template())?;
        std::fs::create_dir_all(self.root_dir.join("templates"))?;
        crate::extensions::replace_file_atomically(&path, json.as_bytes())?;
        Ok(path.file_stem().unwrap_or_default().to_string_lossy().into_owned())
    }

    pub fn load_template(&self, name: &str) -> anyhow::Result<Profile> {
        let raw = std::fs::read_to_string(self.template_path(name)?)
            .with_context(|| format!("Template '{name}' not found"))?;
        serde_json::from_str(&raw).with_context(|| format!("Template '{name}' is damaged"))
    }

    pub fn delete_template(&self, name: &str) -> anyhow::Result<()> {
        std::fs::remove_file(self.template_path(name)?).with_context(|| format!("Template '{name}' not found"))
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn add_profile_activity(
        &self,
        profile_id: &str,
        seconds: i64,
        sessions: i64,
    ) -> anyhow::Result<()> {
        self.add_profile_activity_on(profile_id, &crate::models::utc_day_key(unix_now()), seconds, sessions)
    }

    pub fn add_profile_activity_on(
        &self,
        profile_id: &str,
        day: &str,
        seconds: i64,
        sessions: i64,
    ) -> anyhow::Result<()> {
        if seconds <= 0 && sessions <= 0 {
            return Ok(());
        }
        self.conn.execute(
            "INSERT INTO profile_activity (profile_id, day, attention_seconds, sessions)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(profile_id, day) DO UPDATE SET
               attention_seconds = attention_seconds + excluded.attention_seconds,
               sessions = sessions + excluded.sessions",
            params![profile_id, day, seconds.max(0), sessions.max(0)],
        )?;
        self.refresh_trust_stage(profile_id)
    }

    pub fn activity_sessions(&self, profile_id: &str) -> u64 {
        self.conn
            .query_row(
                "SELECT COALESCE(SUM(sessions), 0) FROM profile_activity WHERE profile_id = ?1",
                [profile_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as u64
    }

    pub fn refresh_trust_stage(&self, profile_id: &str) -> anyhow::Result<()> {
        let (seconds, days): (i64, i64) = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(attention_seconds), 0), COUNT(*)
                 FROM profile_activity
                 WHERE profile_id = ?1 AND attention_seconds > 0",
                [profile_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap_or((0, 0));
        let current: String = self
            .conn
            .query_row(
                "SELECT trust_stage FROM profiles WHERE id = ?1",
                [profile_id],
                |row| row.get(0),
            )
            .unwrap_or_else(|_| "new".to_string());
        let next = TrustStage::from_cli(&current).from_activity(seconds, days);
        self.conn.execute(
            "UPDATE profiles SET trust_stage = ?1 WHERE id = ?2",
            params![next.as_cli_str(), profile_id],
        )?;
        Ok(())
    }

    pub fn get_ip_reputation(&self, ip: &str) -> Option<GeoInfo> {
        let (payload, checked_at): (String, i64) = self
            .conn
            .query_row(
                "SELECT payload, checked_at FROM ip_reputation WHERE ip = ?1",
                [ip],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok()?;
        if unix_now().saturating_sub(checked_at) > 86_400 {
            return None;
        }
        serde_json::from_str(&payload).ok()
    }

    pub fn put_ip_reputation(&self, geo: &GeoInfo) -> anyhow::Result<()> {
        let payload = serde_json::to_string(geo)?;
        self.conn.execute(
            "INSERT INTO ip_reputation (ip, payload, checked_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(ip) DO UPDATE SET payload = excluded.payload, checked_at = excluded.checked_at",
            params![geo.ip, payload, unix_now()],
        )?;
        Ok(())
    }


    pub fn list_profiles(&self) -> anyhow::Result<Vec<Profile>> {
        self.query_profiles_sql(
            &format!("{PROFILE_SELECT} WHERE deleted_at IS NULL ORDER BY created_at DESC"),
        )
    }

    pub fn list_trashed_profiles(&self) -> anyhow::Result<Vec<Profile>> {
        self.query_profiles_sql(
            &format!("{PROFILE_SELECT} WHERE deleted_at IS NOT NULL ORDER BY deleted_at DESC"),
        )
    }

    fn query_profiles_sql(&self, sql: &str) -> anyhow::Result<Vec<Profile>> {
        let mut stmt = self.conn.prepare_cached(sql)?;
        let rows = stmt.query_map([], |row| {
            let os_str: String = row.get(4)?;
            let brand_str: String = row.get(6)?;
            let gpu_str: String = row.get(9)?;

            let proxy = match (
                row.get::<_, Option<String>>(10)?,
                row.get::<_, Option<String>>(11)?,
                row.get::<_, Option<u16>>(12)?,
                row.get::<_, Option<String>>(13)?,
                row.get::<_, Option<String>>(14)?,
            ) {
                (Some(proto), Some(host), Some(port), username, password) if !host.is_empty() => {
                    Some(ProxyConfig {
                        protocol: ProxyProtocol::from_str_lossy(&proto),
                        host,
                        port,
                        username,
                        password,
                        change_ip_url: row
                            .get::<_, Option<String>>(35)
                            .ok()
                            .flatten()
                            .filter(|s| !s.trim().is_empty()),
                    })
                }
                _ => None,
            };

            let resolved_geo = match (
                row.get::<_, Option<String>>(15)?,
                row.get::<_, Option<String>>(16)?,
                row.get::<_, Option<String>>(17)?,
                row.get::<_, Option<String>>(18)?,
                row.get::<_, Option<String>>(19)?,
            ) {
                (Some(ip), Some(country_code), Some(timezone), Some(locale), Some(accept_lang))
                    if !ip.is_empty() =>
                {
                    let latency_ms = row.get::<_, Option<u32>>(31).ok().flatten();
                    let mut geo = GeoInfo::core(
                        ip,
                        country_code,
                        timezone,
                        locale,
                        accept_lang,
                        latency_ms,
                    );
                    if let Some(raw) = row.get::<_, Option<String>>(37).ok().flatten() {
                        geo.apply_quality_json(&raw);
                    }
                    Some(geo)
                }
                _ => None,
            };
            let ip_policy = row
                .get::<_, Option<String>>(36)
                .ok()
                .flatten()
                .as_deref()
                .and_then(IpPolicy::from_cli)
                .unwrap_or_default();

            let window_size: String = row
                .get::<_, Option<String>>(28)?
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| Profile::DEFAULT_WINDOW_SIZE.to_string());
            let raw_tags: String = row.get::<_, Option<String>>(32)?.unwrap_or_default();
            let totp_secret: String = row.get::<_, Option<String>>(33)?.unwrap_or_default();
            let deleted_at: Option<i64> = row.get(34).ok().flatten();

            Ok(Profile {
                id: row.get(0)?,
                name: row.get(1)?,
                group_tag: row.get(2)?,
                tags: Profile::parse_tags_csv(&raw_tags),
                seed: row.get(3)?,
                os_platform: PlatformType::from_str_lossy(&os_str),
                os_version: row.get(5)?,
                brand: BrowserBrand::from_str_lossy(&brand_str),
                brand_version: row.get(7)?,
                hardware_concurrency: row.get(8)?,
                gpu_spoofing: GpuSpoofMode::from_str_lossy(&gpu_str),
                spoof_canvas: row.get::<_, i64>(24).unwrap_or(1) != 0,
                spoof_audio: row.get::<_, i64>(25).unwrap_or(1) != 0,
                spoof_font: row.get::<_, i64>(26).unwrap_or(1) != 0,
                spoof_client_rects: row.get::<_, i64>(27).unwrap_or(1) != 0,
                window_size,
                custom_timezone: row
                    .get::<_, Option<String>>(29)?
                    .filter(|s| !s.trim().is_empty()),
                custom_locale: row
                    .get::<_, Option<String>>(30)?
                    .filter(|s| !s.trim().is_empty()),
                proxy,
                resolved_geo,
                ip_policy,
                trust_stage: row
                    .get::<_, Option<String>>(38)
                    .ok()
                    .flatten()
                    .as_deref()
                    .map(TrustStage::from_cli)
                    .unwrap_or_default(),
                seeded_at: row.get::<_, Option<i64>>(39).ok().flatten(),
                kernel: row.get(40)?,
                home_country: row.get(41)?,
                restore_tabs: row.get::<_, i64>(42)? != 0,
                startup_url: row.get(20)?,
                notes: row.get(21)?,
                totp_secret,
                created_at: row.get(22)?,
                last_launched_at: row.get(23)?,
                deleted_at,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_profile(&self, profile: &Profile) -> anyhow::Result<()> {
        let (
            proxy_protocol,
            proxy_host,
            proxy_port,
            proxy_username,
            proxy_password,
            proxy_change_ip_url,
        ) = match &profile.proxy {
            Some(p) => (
                Some(p.protocol.as_str()),
                Some(p.host.as_str()),
                Some(p.port),
                p.username.as_deref(),
                p.password.as_deref(),
                p.change_ip_url.as_deref(),
            ),
            None => (None, None, None, None, None, None),
        };

        let (geo_ip, geo_country, geo_timezone, geo_locale, geo_accept_lang, geo_latency_ms, geo_quality) =
            match &profile.resolved_geo {
                Some(g) => (
                    Some(g.ip.as_str()),
                    Some(g.country_code.as_str()),
                    Some(g.timezone.as_str()),
                    Some(g.locale.as_str()),
                    Some(g.accept_lang.as_str()),
                    g.latency_ms,
                    Some(g.quality_json()),
                ),
                None => (None, None, None, None, None, None, None),
            };
        let tags_csv = profile.tags_csv();

        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO profiles (
                id, name, group_tag, seed, os_platform, os_version,
                brand, brand_version, hardware_concurrency, gpu_spoofing,
                spoof_canvas, spoof_audio, spoof_font, spoof_client_rects,
                window_size, custom_timezone, custom_locale,
                proxy_protocol, proxy_host, proxy_port, proxy_username, proxy_password,
                geo_ip, geo_country, geo_timezone, geo_locale, geo_accept_lang, geo_latency_ms,
                startup_url, notes, created_at, last_launched_at,
                tags, totp_secret, deleted_at, proxy_change_ip_url,
                ip_policy, geo_quality, trust_stage, seeded_at,
                kernel, home_country, restore_tabs
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14,
                ?15, ?16, ?17,
                ?18, ?19, ?20, ?21, ?22,
                ?23, ?24, ?25, ?26, ?27, ?28,
                ?29, ?30, ?31, ?32,
                ?33, ?34, ?35, ?36,
                ?37, ?38, ?39, ?40,
                ?41, ?42, ?43
            )
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                group_tag = excluded.group_tag,
                seed = excluded.seed,
                os_platform = excluded.os_platform,
                os_version = excluded.os_version,
                brand = excluded.brand,
                brand_version = excluded.brand_version,
                hardware_concurrency = excluded.hardware_concurrency,
                gpu_spoofing = excluded.gpu_spoofing,
                spoof_canvas = excluded.spoof_canvas,
                spoof_audio = excluded.spoof_audio,
                spoof_font = excluded.spoof_font,
                spoof_client_rects = excluded.spoof_client_rects,
                window_size = excluded.window_size,
                custom_timezone = excluded.custom_timezone,
                custom_locale = excluded.custom_locale,
                proxy_protocol = excluded.proxy_protocol,
                proxy_host = excluded.proxy_host,
                proxy_port = excluded.proxy_port,
                proxy_username = excluded.proxy_username,
                proxy_password = excluded.proxy_password,
                geo_ip = excluded.geo_ip,
                geo_country = excluded.geo_country,
                geo_timezone = excluded.geo_timezone,
                geo_locale = excluded.geo_locale,
                geo_accept_lang = excluded.geo_accept_lang,
                geo_latency_ms = excluded.geo_latency_ms,
                startup_url = excluded.startup_url,
                notes = excluded.notes,
                created_at = excluded.created_at,
                tags = excluded.tags,
                totp_secret = excluded.totp_secret,
                proxy_change_ip_url = excluded.proxy_change_ip_url,
                ip_policy = excluded.ip_policy,
                geo_quality = excluded.geo_quality,
                -- An editor opened before the first launch must not wipe what that launch pinned.
                kernel = CASE WHEN excluded.kernel = '' THEN kernel ELSE excluded.kernel END,
                home_country = CASE WHEN excluded.home_country = '' THEN home_country ELSE excluded.home_country END,
                restore_tabs = excluded.restore_tabs",
        )?;
        stmt.execute(params![
            profile.id,
            profile.name,
            profile.group_tag,
            profile.seed,
            profile.os_platform.as_cli_str(),
            profile.os_version,
            profile.brand.as_cli_str(),
            profile.brand_version,
            profile.hardware_concurrency,
            profile.gpu_spoofing.as_str(),
            i64::from(profile.spoof_canvas),
            i64::from(profile.spoof_audio),
            i64::from(profile.spoof_font),
            i64::from(profile.spoof_client_rects),
            profile.window_size,
            profile.custom_timezone.as_deref(),
            profile.custom_locale.as_deref(),
            proxy_protocol,
            proxy_host,
            proxy_port,
            proxy_username,
            proxy_password,
            geo_ip,
            geo_country,
            geo_timezone,
            geo_locale,
            geo_accept_lang,
            geo_latency_ms,
            profile.startup_url,
            profile.notes,
            profile.created_at,
            profile.last_launched_at,
            tags_csv,
            profile.totp_secret,
            profile.deleted_at,
            proxy_change_ip_url,
            profile.ip_policy.as_cli_str(),
            geo_quality,
            profile.trust_stage.as_cli_str(),
            profile.seeded_at,
            profile.kernel,
            profile.home_country,
            i64::from(profile.restore_tabs),
        ])?;
        if !profile.group_tag.trim().is_empty() {
            let _ = self.insert_group(profile.group_tag.trim());
        }
        Ok(())
    }

    pub fn update_resolved_geo(
        &self,
        profile_id: &str,
        geo: Option<&GeoInfo>,
    ) -> anyhow::Result<()> {
        let (ip, country, tz, locale, accept_lang, latency_ms, quality) = match geo {
            Some(g) => (
                Some(g.ip.as_str()),
                Some(g.country_code.as_str()),
                Some(g.timezone.as_str()),
                Some(g.locale.as_str()),
                Some(g.accept_lang.as_str()),
                g.latency_ms,
                Some(g.quality_json()),
            ),
            None => (None, None, None, None, None, None, None),
        };
        let mut stmt = self.conn.prepare_cached(
            "UPDATE profiles
             SET geo_ip = ?1, geo_country = ?2, geo_timezone = ?3, geo_locale = ?4, geo_accept_lang = ?5, geo_latency_ms = ?6, geo_quality = ?7
             WHERE id = ?8",
        )?;
        stmt.execute(params![
            ip,
            country,
            tz,
            locale,
            accept_lang,
            latency_ms,
            quality,
            profile_id
        ])?;
        Ok(())
    }

    pub fn mark_profile_seeded(&self, profile_id: &str) -> anyhow::Result<()> {
        let mut stmt = self
            .conn
            .prepare_cached("UPDATE profiles SET seeded_at = ?1 WHERE id = ?2")?;
        stmt.execute(params![unix_now(), profile_id])?;
        Ok(())
    }

    pub fn touch_last_launched(&self, profile_id: &str) -> anyhow::Result<()> {
        let mut stmt = self
            .conn
            .prepare_cached("UPDATE profiles SET last_launched_at = ?1 WHERE id = ?2")?;
        stmt.execute(params![unix_now(), profile_id])?;
        Ok(())
    }

    pub fn soft_delete_profile(&self, profile_id: &str) -> anyhow::Result<()> {
        let mut stmt = self
            .conn
            .prepare_cached("UPDATE profiles SET deleted_at = ?1 WHERE id = ?2")?;
        stmt.execute(params![unix_now(), profile_id])?;
        Ok(())
    }

    pub fn restore_profile(&self, profile_id: &str) -> anyhow::Result<()> {
        let mut stmt = self
            .conn
            .prepare_cached("UPDATE profiles SET deleted_at = NULL WHERE id = ?1")?;
        stmt.execute(params![profile_id])?;
        Ok(())
    }

    pub fn update_profile_quick_meta(
        &self,
        profile_id: &str,
        notes: &str,
        tags: &[String],
        totp_secret: &str,
    ) -> anyhow::Result<()> {
        let tags_csv = tags.join(",");
        let mut stmt = self.conn.prepare_cached(
            "UPDATE profiles SET notes = ?1, tags = ?2, totp_secret = ?3 WHERE id = ?4",
        )?;
        stmt.execute(params![notes.trim(), tags_csv, totp_secret.trim(), profile_id])?;
        Ok(())
    }

    pub fn delete_profile(&self, profile_id: &str) -> anyhow::Result<()> {
        self.conn.execute("DELETE FROM profile_accounts WHERE profile_id = ?1", params![profile_id])?;
        let mut stmt = self
            .conn
            .prepare_cached("DELETE FROM profiles WHERE id = ?1")?;
        stmt.execute(params![profile_id])?;
        Ok(())
    }

    /// Permanent delete: the row goes first, so a busy DB never leaves a Trash entry whose data is already wiped.
    pub fn purge_profile(&self, profile_id: &str) -> anyhow::Result<()> {
        self.delete_profile(profile_id)?;
        self.wipe_profile_data(profile_id)
    }
    /// Exports all profiles to `~/Downloads/bonlogin_profiles_backup.json`.
    pub fn export_profiles_json(&self) -> anyhow::Result<(PathBuf, String)> {
        self.export_profiles_json_to(None)
    }

    pub fn export_profiles_json_to(
        &self,
        custom_out: Option<&std::path::Path>,
    ) -> anyhow::Result<(PathBuf, String)> {
        let profiles = self.list_profiles()?;
        let json = serde_json::to_string_pretty(&profiles)?;
        let path = custom_out
            .map(PathBuf::from)
            .unwrap_or_else(|| self.backups_dir().join("bonlogin_profiles_backup.json"));
        crate::extensions::replace_file_atomically(&path, json.as_bytes())?;
        Ok((path, json))
    }

    /// Imports profiles from a JSON array string (generating new UUIDs if an ID already exists).
    pub fn import_profiles_json(&self, raw_json: &str) -> anyhow::Result<usize> {
        let parsed: Vec<Profile> = serde_json::from_str(raw_json.trim())?;
        let mut existing_ids: std::collections::HashSet<String> = self
            .list_profiles()?
            .into_iter()
            .chain(self.list_trashed_profiles()?)
            .map(|p| p.id)
            .collect();
        self.with_transaction(|db| {
            let mut count = 0;
            for mut p in parsed {
                let invalid_id = uuid::Uuid::parse_str(&p.id).is_err();
                if invalid_id || !existing_ids.insert(p.id.clone()) {
                    if !invalid_id {
                        // A copy of an existing profile must not share its fingerprint seed.
                        p.reseed();
                    }
                    p.id = uuid::Uuid::new_v4().to_string();
                    existing_ids.insert(p.id.clone());
                }
                db.upsert_profile(&p)?;
                count += 1;
            }
            Ok(count)
        })
    }

    /// Exports all active profiles to `~/Downloads/bonlogin_profiles.csv` (`name,group,os,brand,proxy,totp_secret,tags,startup_url,notes`).
    pub fn export_profiles_csv(&self) -> anyhow::Result<(PathBuf, String)> {
        self.export_profiles_csv_to(None)
    }

    pub fn export_profiles_csv_to(
        &self,
        custom_out: Option<&std::path::Path>,
    ) -> anyhow::Result<(PathBuf, String)> {
        fn csv_cell(val: &str) -> String {
            let clean = val.replace(['\r', '\n'], " ");
            if clean.contains([',', '"']) {
                format!("\"{}\"", clean.replace('"', "\"\""))
            } else {
                clean
            }
        }
        let profiles = self.list_profiles()?;
        let mut lines = Vec::with_capacity(profiles.len() + 1);
        lines.push("name,group,os,brand,proxy,totp_secret,tags,startup_url,notes".to_string());
        for p in &profiles {
            let proxy_s = p
                .proxy
                .as_ref()
                .map(ProxyConfig::to_editable_string)
                .unwrap_or_default();
            lines.push(
                [
                    csv_cell(&p.name),
                    csv_cell(&p.group_tag),
                    csv_cell(p.os_platform.as_cli_str()),
                    csv_cell(p.brand.as_cli_str()),
                    csv_cell(&proxy_s),
                    csv_cell(&p.totp_secret),
                    csv_cell(&p.tags_csv()),
                    csv_cell(&p.startup_url),
                    csv_cell(&p.notes),
                ]
                .join(","),
            );
        }
        let csv = lines.join("\n");
        let path = custom_out
            .map(PathBuf::from)
            .unwrap_or_else(|| self.backups_dir().join("bonlogin_profiles.csv"));
        crate::extensions::replace_file_atomically(&path, csv.as_bytes())?;
        Ok((path, csv))
    }

    /// Imports profiles from table rows (see `import::read_table`). One bad row imports nothing.
    pub fn import_profiles_table(&self, rows: Vec<Vec<String>>) -> anyhow::Result<crate::import::ImportReport> {
        let (rows, ignored_columns) = crate::import::map_rows(rows);
        let mut report = crate::import::ImportReport { ignored_columns, ..Default::default() };
        let mut parsed = Vec::with_capacity(rows.len());
        for (row, f) in rows {
            let get = |key: &str| f.get(key).map(String::as_str);
            let Some(name) = get("name").or_else(|| get("fallback_name")) else {
                continue;
            };
            let os = match (get("os"), get("ua").unwrap_or("")) {
                (Some(os), _) => PlatformType::from_str_lossy(os),
                (None, ua) if ua.contains("Windows NT") => PlatformType::Windows,
                (None, ua) if ua.contains("X11; Linux") => PlatformType::Linux,
                _ => PlatformType::MacOS,
            };
            let mut p = Profile::new_default(name, os);
            if let Some(g) = get("group") {
                p.group_tag = g.to_string();
            }
            if let Some(b) = get("brand") {
                p.set_brand(BrowserBrand::from_str_lossy(b));
            }
            // A bad proxy must fail the import: importing it as "no proxy" would launch on the real IP.
            p.proxy = Self::proxy_from_row(&f).with_context(|| format!("CSV row {row}: invalid proxy"))?;
            if let Some(totp) = get("totp") {
                p.totp_secret = totp.to_string();
            }
            if let Some(tags) = get("tags") {
                p.tags = Profile::parse_tags_csv(tags);
            }
            if let Some(url) = get("url") {
                p.startup_url = url.to_string();
            }
            if let Some(note) = get("notes") {
                p.notes = note.to_string();
            }
            if let Some(raw) = get("cookies") {
                crate::cookies::parse_and_normalize_cookies(raw, Some(&p.startup_url))
                    .with_context(|| format!("CSV row {row}: invalid cookies"))?;
            }
            parsed.push((p, f));
        }
        self.with_transaction(|db| {
            for (p, f) in &parsed {
                db.upsert_profile(p)?;
                if let (Some(user), Some(pass)) = (f.get("username"), f.get("password")) {
                    // `platform` is a site in AdsPower exports but can be a bare label elsewhere.
                    let site = [f.get("site"), f.get("url")]
                        .into_iter()
                        .flatten()
                        .find_map(|s| crate::vault::normalize_site(s.split([',', ' ']).next().unwrap_or(s)).ok());
                    match site {
                        Some(site) => {
                            db.save_account(&p.id, &site, user, pass)?;
                            report.saved_logins += 1;
                        }
                        None => report.logins_without_site += 1,
                    }
                }
                if let Some(raw) = f.get("cookies") {
                    db.save_prelaunch_cookies(&p.short_id(), raw)?;
                    report.with_cookies += 1;
                }
                report.ids.push(p.id.clone());
            }
            Ok(())
        })?;
        report.imported = report.ids.len();
        Ok(report)
    }

    fn proxy_from_row(f: &crate::import::Fields) -> anyhow::Result<Option<ProxyConfig>> {
        let get = |key: &str| f.get(key).map(String::as_str).filter(|v| !v.is_empty());
        let kind = get("proxy_type").unwrap_or("").to_ascii_lowercase();
        if matches!(kind.as_str(), "noproxy" | "no_proxy" | "none" | "direct" | "直连") {
            return Ok(None);
        }
        let protocol = if kind.contains("socks") { ProxyProtocol::Socks5 } else { ProxyProtocol::Http };
        if let Some(raw) = get("proxy") {
            return ProxyConfig::parse_with_default_protocol(raw, protocol).with_context(|| format!("'{raw}'"));
        }
        if let Some(host) = get("proxy_host") {
            let port = get("proxy_port").context("the proxy port is missing")?;
            return Ok(Some(ProxyConfig {
                protocol,
                host: host.to_string(),
                port: port.parse().with_context(|| format!("port '{port}'"))?,
                username: get("proxy_user").map(str::to_string),
                password: get("proxy_pass").map(str::to_string),
                change_ip_url: None,
            }));
        }
        if let Some(id) = get("proxy_id").filter(|id| *id != "0") {
            anyhow::bail!("the table only has the other app's proxy number '{id}', not its address");
        }
        Ok(None)
    }

    // -----------------------------------------------------------------------
    // Saved Proxies & Proxy Groups CRUD
    // -----------------------------------------------------------------------

    pub fn list_proxies(&self) -> anyhow::Result<Vec<SavedProxy>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT
                id, name, group_tag, protocol, host, port, username, password,
                geo_ip, geo_country, geo_timezone, geo_locale, geo_accept_lang,
                geo_latency_ms, last_error, created_at, expired_at, change_ip_url,
                geo_quality
             FROM proxies
             ORDER BY created_at DESC",
        )?;

        let rows = stmt.query_map([], |row| {
            let proto_str: String = row.get(3)?;
            let resolved_geo = match (
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Option<String>>(10)?,
                row.get::<_, Option<String>>(11)?,
                row.get::<_, Option<String>>(12)?,
            ) {
                (Some(ip), Some(country_code), Some(timezone), Some(locale), Some(accept_lang))
                    if !ip.is_empty() =>
                {
                    Some({
                        let mut geo = GeoInfo::core(
                            ip,
                            country_code,
                            timezone,
                            locale,
                            accept_lang,
                            row.get::<_, Option<u32>>(13).ok().flatten(),
                        );
                        if let Some(raw) = row.get::<_, Option<String>>(18).ok().flatten() {
                            geo.apply_quality_json(&raw);
                        }
                        geo
                    })
                }
                _ => None,
            };

            Ok(SavedProxy {
                id: row.get(0)?,
                name: row.get(1)?,
                group_tag: row.get(2)?,
                config: ProxyConfig {
                    protocol: ProxyProtocol::from_str_lossy(&proto_str),
                    host: row.get(4)?,
                    port: row.get(5)?,
                    username: row.get(6)?,
                    password: row.get(7)?,
                    change_ip_url: row
                        .get::<_, Option<String>>(17)
                        .ok()
                        .flatten()
                        .filter(|s| !s.trim().is_empty()),
                },
                resolved_geo,
                last_error: row
                    .get::<_, Option<String>>(14)?
                    .filter(|s| !s.trim().is_empty()),
                created_at: row.get(15)?,
                expired_at: row.get(16)?,
            })
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_proxy(&self, proxy: &SavedProxy) -> anyhow::Result<()> {
        let (geo_ip, geo_country, geo_tz, geo_loc, geo_lang, geo_ms, geo_quality) =
            match &proxy.resolved_geo {
                Some(g) => (
                    Some(g.ip.as_str()),
                    Some(g.country_code.as_str()),
                    Some(g.timezone.as_str()),
                    Some(g.locale.as_str()),
                    Some(g.accept_lang.as_str()),
                    g.latency_ms,
                    Some(g.quality_json()),
                ),
                None => (None, None, None, None, None, None, None),
            };

        self.with_transaction(|db| {
            db.conn
                .prepare_cached(
                    "INSERT INTO proxies (
                        id, name, group_tag, protocol, host, port, username, password,
                        geo_ip, geo_country, geo_timezone, geo_locale, geo_accept_lang,
                        geo_latency_ms, last_error, created_at, expired_at, change_ip_url,
                        geo_quality
                    ) VALUES (
                        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                        ?9, ?10, ?11, ?12, ?13,
                        ?14, ?15, ?16, ?17, ?18, ?19
                    )
                    ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        group_tag = excluded.group_tag,
                        protocol = excluded.protocol,
                        host = excluded.host,
                        port = excluded.port,
                        username = excluded.username,
                        password = excluded.password,
                        geo_ip = excluded.geo_ip,
                        geo_country = excluded.geo_country,
                        geo_timezone = excluded.geo_timezone,
                        geo_locale = excluded.geo_locale,
                        geo_accept_lang = excluded.geo_accept_lang,
                        geo_latency_ms = excluded.geo_latency_ms,
                        last_error = excluded.last_error,
                        expired_at = excluded.expired_at,
                        change_ip_url = excluded.change_ip_url,
                        geo_quality = excluded.geo_quality",
                )?
                .execute(params![
                    proxy.id,
                    proxy.name,
                    proxy.group_tag,
                    proxy.config.protocol.as_str(),
                    proxy.config.host,
                    proxy.config.port,
                    proxy.config.username.as_deref(),
                    proxy.config.password.as_deref(),
                    geo_ip,
                    geo_country,
                    geo_tz,
                    geo_loc,
                    geo_lang,
                    geo_ms,
                    proxy.last_error.as_deref(),
                    proxy.created_at,
                    proxy.expired_at,
                    proxy.config.change_ip_url.as_deref(),
                    geo_quality,
                ])?;
            db.conn
                .prepare_cached(
                    "UPDATE profiles
                     SET proxy_change_ip_url = ?1
                     WHERE proxy_protocol = ?2 AND proxy_host = ?3 AND proxy_port = ?4
                       AND proxy_username IS ?5",
                )?
                .execute(params![
                    proxy.config.change_ip_url.as_deref(),
                    proxy.config.protocol.as_str(),
                    proxy.config.host,
                    proxy.config.port,
                    proxy.config.username.as_deref(),
                ])?;
            if !proxy.group_tag.trim().is_empty() {
                let _ = db.insert_tag(proxy.group_tag.trim());
            }
            Ok(())
        })
    }

    pub fn update_saved_proxy_check(
        &self,
        proxy_id: &str,
        geo: Option<&GeoInfo>,
        err: Option<&str>,
    ) -> anyhow::Result<()> {
        let (ip, country, tz, locale, accept_lang, latency_ms, quality) = match geo {
            Some(g) => (
                Some(g.ip.as_str()),
                Some(g.country_code.as_str()),
                Some(g.timezone.as_str()),
                Some(g.locale.as_str()),
                Some(g.accept_lang.as_str()),
                g.latency_ms,
                Some(g.quality_json()),
            ),
            None => (None, None, None, None, None, None, None),
        };
        let mut stmt = self.conn.prepare_cached(
            "UPDATE proxies
             SET geo_ip = ?1, geo_country = ?2, geo_timezone = ?3, geo_locale = ?4,
                 geo_accept_lang = ?5, geo_latency_ms = ?6, last_error = ?7, geo_quality = ?8
             WHERE id = ?9",
        )?;
        stmt.execute(params![
            ip,
            country,
            tz,
            locale,
            accept_lang,
            latency_ms,
            err,
            quality,
            proxy_id
        ])?;
        Ok(())
    }

    /// Updates cached GeoIP across all saved proxies and profiles matching `(protocol, host, port, username)`.
    pub fn sync_geo_for_proxy_endpoint(
        &self,
        cfg: &ProxyConfig,
        geo: &GeoInfo,
    ) -> anyhow::Result<()> {
        let proto = cfg.protocol.as_str();
        let user = cfg.username.as_deref();
        let quality = geo.quality_json();
        self.with_transaction(|db| {
            db.conn
                .prepare_cached(
                    "UPDATE proxies
                     SET geo_ip = ?1, geo_country = ?2, geo_timezone = ?3, geo_locale = ?4,
                         geo_accept_lang = ?5, geo_latency_ms = ?6, last_error = NULL,
                         geo_quality = ?7
                     WHERE protocol = ?8 AND host = ?9 AND port = ?10 AND username IS ?11",
                )?
                .execute(params![
                    geo.ip,
                    geo.country_code,
                    geo.timezone,
                    geo.locale,
                    geo.accept_lang,
                    geo.latency_ms,
                    quality,
                    proto,
                    cfg.host,
                    cfg.port,
                    user
                ])?;
            db.conn
                .prepare_cached(
                    "UPDATE profiles
                     SET geo_ip = ?1, geo_country = ?2, geo_timezone = ?3, geo_locale = ?4,
                         geo_accept_lang = ?5, geo_latency_ms = ?6, geo_quality = ?7
                     WHERE proxy_protocol = ?8 AND proxy_host = ?9 AND proxy_port = ?10
                       AND proxy_username IS ?11",
                )?
                .execute(params![
                    geo.ip,
                    geo.country_code,
                    geo.timezone,
                    geo.locale,
                    geo.accept_lang,
                    geo.latency_ms,
                    quality,
                    proto,
                    cfg.host,
                    cfg.port,
                    user
                ])?;
            Ok(())
        })
    }

    /// Profiles hold a copy of their proxy, so an edited saved proxy must be pushed to every profile
    /// on the old `(protocol, host, port, username)`. Their cached geo is dropped: it described the old exit.
    pub fn repoint_profiles_proxy(&self, old: &ProxyConfig, new: &ProxyConfig) -> anyhow::Result<usize> {
        Ok(self
            .conn
            .prepare_cached(
                "UPDATE profiles
                 SET proxy_protocol = ?1, proxy_host = ?2, proxy_port = ?3, proxy_username = ?4,
                     proxy_password = ?5, geo_ip = NULL, geo_country = NULL, geo_timezone = NULL,
                     geo_locale = NULL, geo_accept_lang = NULL, geo_latency_ms = NULL, geo_quality = NULL
                 WHERE proxy_protocol = ?6 AND proxy_host = ?7 AND proxy_port = ?8
                   AND proxy_username IS ?9",
            )?
            .execute(params![
                new.protocol.as_str(),
                new.host,
                new.port,
                new.username.as_deref(),
                new.password.as_deref(),
                old.protocol.as_str(),
                old.host,
                old.port,
                old.username.as_deref(),
            ])?)
    }

    pub fn delete_proxy(&self, proxy_id: &str) -> anyhow::Result<()> {
        let mut stmt = self
            .conn
            .prepare_cached("DELETE FROM proxies WHERE id = ?1")?;
        stmt.execute(params![proxy_id])?;
        Ok(())
    }

    pub fn list_groups(&self) -> anyhow::Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT name FROM profile_groups ORDER BY created_at ASC, name ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        // Return actual groups without re-seeding deleted defaults
        Ok(out)
    }

    pub fn insert_group(&self, name: &str) -> anyhow::Result<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let mut stmt = self.conn.prepare_cached(
            "INSERT OR IGNORE INTO profile_groups (name, created_at) VALUES (?1, ?2)",
        )?;
        stmt.execute(params![trimmed, unix_now()])?;
        Ok(())
    }

    pub fn delete_group(&self, name: &str) -> anyhow::Result<()> {
        let trimmed = name.trim();
        self.with_transaction(|db| {
            db.conn
                .prepare_cached("DELETE FROM profile_groups WHERE name = ?1 COLLATE NOCASE")?
                .execute(params![trimmed])?;
            db.conn
                .prepare_cached(
                    "UPDATE profiles SET group_tag = '' WHERE group_tag = ?1 COLLATE NOCASE",
                )?
                .execute(params![trimmed])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn list_tags(&self) -> anyhow::Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT name FROM proxy_tags ORDER BY created_at ASC, name ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        // Return actual tags without re-seeding deleted defaults
        Ok(out)
    }

    pub fn insert_tag(&self, name: &str) -> anyhow::Result<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let mut stmt = self
            .conn
            .prepare_cached("INSERT OR IGNORE INTO proxy_tags (name, created_at) VALUES (?1, ?2)")?;
        stmt.execute(params![trimmed, unix_now()])?;
        Ok(())
    }

    pub fn delete_tag(&self, name: &str) -> anyhow::Result<()> {
        let trimmed = name.trim();
        self.with_transaction(|db| {
            db.conn
                .prepare_cached("DELETE FROM proxy_tags WHERE name = ?1 COLLATE NOCASE")?
                .execute(params![trimmed])?;
            db.conn
                .prepare_cached(
                    "UPDATE proxies SET group_tag = '' WHERE group_tag = ?1 COLLATE NOCASE",
                )?
                .execute(params![trimmed])?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn list_extensions(&self) -> anyhow::Result<Vec<BrowserExtension>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, name, icon_label, icon_bg, is_default, enabled, source_url, folder_path, created_at
             FROM extensions
             ORDER BY is_default DESC, created_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(BrowserExtension {
                id: row.get(0)?,
                name: row.get(1)?,
                icon_label: row.get(2)?,
                icon_bg: row.get(3)?,
                is_default: row.get::<_, i32>(4)? != 0,
                enabled: row.get::<_, i32>(5)? != 0,
                source_url: row.get(6)?,
                folder_path: row.get(7)?,
                created_at: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_extension(&self, ext: &BrowserExtension) -> anyhow::Result<()> {
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO extensions (id, name, icon_label, icon_bg, is_default, enabled, source_url, folder_path, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                icon_label = excluded.icon_label,
                icon_bg = excluded.icon_bg,
                enabled = excluded.enabled,
                source_url = excluded.source_url,
                folder_path = excluded.folder_path",
        )?;
        stmt.execute(params![
                ext.id,
                ext.name,
                ext.icon_label,
                ext.icon_bg,
                i32::from(ext.is_default),
                i32::from(ext.enabled),
                ext.source_url,
                ext.folder_path,
                ext.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn set_extension_enabled(&self, id: &str, enabled: bool) -> anyhow::Result<()> {
        let mut stmt = self
            .conn
            .prepare_cached("UPDATE extensions SET enabled = ?2 WHERE id = ?1")?;
        stmt.execute(params![id, i32::from(enabled)])?;
        Ok(())
    }

    pub fn delete_extension(&self, id: &str) -> anyhow::Result<bool> {
        let mut stmt = self
            .conn
            .prepare_cached("DELETE FROM extensions WHERE id = ?1 AND is_default = 0")?;
        let affected = stmt.execute(params![id])?;
        Ok(affected > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::IpKind;

    #[test]
    fn test_stale_upsert_keeps_trash_state() {
        let db = Database::open_in_memory().unwrap();
        let mut stale = Profile::new_default("Stale GUI copy", PlatformType::MacOS);
        db.upsert_profile(&stale).unwrap();
        db.soft_delete_profile(&stale.id).unwrap();
        stale.notes = "edited from an old in-memory copy".to_string();
        db.upsert_profile(&stale).unwrap();
        assert!(db.list_profiles().unwrap().is_empty());
        assert_eq!(db.list_trashed_profiles().unwrap()[0].notes, stale.notes);
    }

    #[test]
    fn test_db_crud() {
        let db = Database::open_in_memory().unwrap();
        assert!(db.list_profiles().unwrap().is_empty());

        let mut custom = Profile::new_default("FB Ads - US 01", PlatformType::Windows);
        custom.group_tag = "Facebook".to_string();
        custom.seed = 424242;
        custom.brand = BrowserBrand::Edge;
        custom.hardware_concurrency = 16;
        custom.gpu_spoofing = GpuSpoofMode::SeedGenerated;
        custom.spoof_font = false;
        custom.window_size = "1920,1080".to_string();
        custom.custom_timezone = Some("Europe/Berlin".to_string());
        custom.proxy = Some(ProxyConfig {
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.10".to_string(),
            port: 1080,
            username: Some("user1".to_string()),
            password: Some("pass1".to_string()),
            change_ip_url: Some("http://rotate.local/api".to_string()),
        });
        custom.ip_policy = IpPolicy::NoHosting;
        custom.resolved_geo = Some(GeoInfo::core(
            "198.51.100.10".to_string(),
            "DE".to_string(),
            "Europe/Berlin".to_string(),
            "de-DE".to_string(),
            "de-DE,de,en-US;q=0.9".to_string(),
            Some(142),
        ));
        db.upsert_profile(&custom).unwrap();

        let all = db.list_profiles().unwrap();
        assert_eq!(all.len(), 1);
        let fetched = &all[0];
        assert_eq!(fetched.id, custom.id);
        assert_eq!(
            fetched.resolved_geo.as_ref().and_then(|g| g.latency_ms),
            Some(142)
        );
        assert_eq!(fetched.ip_policy, IpPolicy::NoHosting);
        assert_eq!(fetched.trust_stage, TrustStage::New);
        db.add_profile_activity(&custom.id, 30, 1).unwrap();
        db.add_profile_activity_on(&custom.id, "2020-01-02", 20 * 60, 1)
            .unwrap();
        assert_eq!(
            db.list_profiles().unwrap()[0].trust_stage,
            TrustStage::Mature
        );
        let mut hosted = fetched.resolved_geo.clone().unwrap();
        hosted.is_hosting = Some(true);
        hosted.ip_kind = IpKind::Hosting;
        hosted.asn = "AS16509".into();
        db.put_ip_reputation(&hosted).unwrap();
        assert_eq!(
            db.get_ip_reputation(&hosted.ip).and_then(|g| g.is_hosting),
            Some(true)
        );

        let json = serde_json::to_string(&vec![fetched.clone()]).unwrap();
        let imported = db.import_profiles_json(&json).unwrap();
        assert_eq!(imported, 1);
        assert_eq!(db.list_profiles().unwrap().len(), 2);
        db.delete_profile(&custom.id).unwrap();

        // Test SavedProxy CRUD & groups
        let sp = SavedProxy::new(
            "US Resi #01",
            "US-Residential",
            ProxyConfig {
                protocol: ProxyProtocol::Socks5,
                host: "203.0.113.55".to_string(),
                port: 1080,
                username: Some("u".to_string()),
                password: Some("p".to_string()),
                change_ip_url: None,
            },
        );
        let _ = sp;
        let mut sp = SavedProxy::new(
            "US Resi #01",
            "US-Residential",
            ProxyConfig {
                protocol: ProxyProtocol::Socks5,
                host: "203.0.113.55".to_string(),
                port: 1080,
                username: Some("u".to_string()),
                password: Some("p".to_string()),
                change_ip_url: Some("https://rotate.example.com/key".to_string()),
            },
        );
        sp.expired_at = SavedProxy::parse_expiration_input("24/03/2027");
        assert!(sp.expired_at.is_some());
        assert!(sp.format_expired_at().starts_with("24/03/2027"));
        db.upsert_proxy(&sp).unwrap();
        let proxies = db.list_proxies().unwrap();
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0].group_tag, "US-Residential");
        assert_eq!(proxies[0].expired_at, sp.expired_at);
        db.delete_proxy(&sp.id).unwrap();
        assert!(db.list_proxies().unwrap().is_empty());

        db.insert_group("Campaign-A").unwrap();
        assert!(db.list_groups().unwrap().contains(&"Campaign-A".to_string()));
        db.delete_group("Campaign-A").unwrap();
        assert!(!db.list_groups().unwrap().contains(&"Campaign-A".to_string()));

        db.insert_tag("ISP-VN").unwrap();
        assert!(db.list_tags().unwrap().contains(&"ISP-VN".to_string()));
        db.delete_tag("ISP-VN").unwrap();
        assert!(!db.list_tags().unwrap().contains(&"ISP-VN".to_string()));

        // Test Extensions CRUD & toggle
        let seeded = db.list_extensions().unwrap();
        assert_eq!(seeded.len(), 14);
        assert!(seeded.iter().all(|e| e.is_default && !e.enabled));
        let ext = BrowserExtension {
            id: "custom-ext".to_string(),
            name: "Custom Ext".to_string(),
            icon_label: "🧩".to_string(),
            icon_bg: 0xEA580C,
            is_default: false,
            enabled: false,
            source_url: "nkbihfbeogaeaoehlefnkodbefgpgknn".to_string(),
            folder_path: String::new(),
            created_at: 100,
        };
        db.upsert_extension(&ext).unwrap();
        db.set_extension_enabled("custom-ext", true).unwrap();
        assert!(
            db.list_extensions()
                .unwrap()
                .iter()
                .find(|e| e.id == "custom-ext")
                .unwrap()
                .enabled
        );
        assert!(!db.delete_extension("metamask").unwrap());
        assert!(db.delete_extension("custom-ext").unwrap());
        assert_eq!(db.list_extensions().unwrap().len(), 14);

        assert_eq!(
            BrowserExtension::extract_chrome_store_id(
                "https://chromewebstore.google.com/detail/cookie-editor/hlkenndednhfkekhgcdicdfddnkalmdm?hl=en"
            ),
            Some("hlkenndednhfkekhgcdicdfddnkalmdm".to_string())
        );
        // CRX3 header stripping test
        let mut fake_crx = Vec::new();
        fake_crx.extend_from_slice(b"Cr24");
        fake_crx.extend_from_slice(&3u32.to_le_bytes());
        fake_crx.extend_from_slice(&4u32.to_le_bytes());
        fake_crx.extend_from_slice(b"ABCD");
        fake_crx.extend_from_slice(b"PK\x03\x04ZIPDATA");
        let stripped = crate::extensions::strip_crx_header(&fake_crx).unwrap();
        assert_eq!(stripped, b"PK\x03\x04ZIPDATA");

        // Test savepoint transaction rollback on error and commit on success
        let before_len = db.list_profiles().unwrap().len();
        let err_res: anyhow::Result<()> = db.with_transaction(|tx| {
            let p = Profile::new_default("RolledBack", PlatformType::MacOS);
            tx.upsert_profile(&p)?;
            anyhow::bail!("simulated batch error");
        });
        assert!(err_res.is_err());
        assert_eq!(db.list_profiles().unwrap().len(), before_len);

        // Test CSV export and import round-trip
        let (csv_path, csv_txt) = db.export_profiles_csv().unwrap();
        let _ = std::fs::remove_file(&csv_path);
        assert!(csv_txt.starts_with("name,group,os,brand,proxy,totp_secret,tags,startup_url,notes"));
        let imported_csv = db
            .import_profiles_table(crate::import::parse_text(
                "name,group,os,brand,proxy,totp_secret,tags,startup_url,notes\n\
                 \"Seller, 01\",TikTok,windows,edge,socks5:1.2.3.4:1080:u:p|http://rot.local,JBSWY3DPEHPK3PXP,\"Live,VIP\",https://tiktok.com,Main shop",
            ).unwrap())
            .unwrap()
            .imported;
        assert_eq!(imported_csv, 1);
        let list_after = db.list_profiles().unwrap();
        let seller = list_after.iter().find(|p| p.name == "Seller, 01").unwrap();
        assert_eq!(seller.group_tag, "TikTok");
        assert_eq!(seller.os_platform, PlatformType::Windows);
        assert_eq!(seller.brand, BrowserBrand::Edge);
        assert_eq!(seller.totp_secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(seller.tags, vec!["Live", "VIP"]);
        assert_eq!(
            seller
                .proxy
                .as_ref()
                .and_then(|x| x.change_ip_url.as_deref()),
            Some("http://rot.local")
        );

        let ver: i32 = db
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 1);
        db.init_schema().unwrap();
        assert_eq!(db.list_profiles().unwrap().len(), list_after.len());
    }

    #[test]
    fn test_csv_import_rejects_bad_proxy_instead_of_dropping_it() {
        let tmp_root = std::env::temp_dir().join(format!(
            "bonlogin-csv-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let ws = Workspace::open_at(&tmp_root).unwrap();
        let before = ws.list_profiles().unwrap().len();
        let csv = "name,group,os,brand,proxy\nGood,,macos,chrome,1.2.3.4:8080\nBad,,macos,chrome,host:notaport";
        let err = ws.import_profiles_table(crate::import::parse_text(csv).unwrap()).unwrap_err();
        assert!(format!("{err:#}").contains("CSV row 3"), "{err:#}");
        // Nothing imported: a half-imported batch would leave the bad row's sibling rows behind.
        assert_eq!(ws.list_profiles().unwrap().len(), before);
        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn test_workspace_isolation_cookie_precedence_and_proxy_username_sync() {
        let tmp_root = std::env::temp_dir().join(format!(
            "bonlogin-ws-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let ws = Workspace::open_at(&tmp_root).unwrap();
        assert_eq!(ws.root_dir(), tmp_root.as_path());

        // 1. Canonical cookie precedence: prelaunch.json wins over older state.json
        let sid = "ckprec01";
        std::fs::write(
            ws.states_dir().join(format!("bon_{sid}_state.json")),
            r#"{"cookies":[{"name":"old","value":"1"}]}"#,
        )
        .unwrap();
        assert!(ws.read_saved_cookies(sid).unwrap().contains("\"old\""));
        std::fs::write(
            ws.states_dir().join(format!("bon_{sid}_prelaunch.json")),
            r#"{"cookies":[{"name":"fresh","value":"2"}]}"#,
        )
        .unwrap();
        assert!(ws.read_saved_cookies(sid).unwrap().contains("\"fresh\""));

        // 2. Residential gateway sharing (protocol, host, port) across US vs JP usernames
        let mut p_us = Profile::new_default("Resi US", PlatformType::MacOS);
        p_us.proxy = Some(ProxyConfig {
            protocol: ProxyProtocol::Socks5,
            host: "gw.resi.example".to_string(),
            port: 22225,
            username: Some("acct-country-us".to_string()),
            password: Some("pw".to_string()),
            change_ip_url: None,
        });
        let mut p_jp = Profile::new_default("Resi JP", PlatformType::MacOS);
        p_jp.proxy = Some(ProxyConfig {
            protocol: ProxyProtocol::Socks5,
            host: "gw.resi.example".to_string(),
            port: 22225,
            username: Some("acct-country-jp".to_string()),
            password: Some("pw".to_string()),
            change_ip_url: None,
        });
        ws.upsert_profile(&p_us).unwrap();
        ws.upsert_profile(&p_jp).unwrap();

        let sp_us = SavedProxy::new(
            "US Sticky",
            "Resi",
            ProxyConfig {
                change_ip_url: Some("https://rotate.example/us".to_string()),
                ..p_us.proxy.clone().unwrap()
            },
        );
        ws.upsert_proxy(&sp_us).unwrap();
        let us_geo = GeoInfo::core(
            "198.51.100.1".to_string(),
            "US".to_string(),
            "America/New_York".to_string(),
            "en-US".to_string(),
            "en-US,en;q=0.9".to_string(),
            Some(45),
        );
        ws.sync_geo_for_proxy_endpoint(&sp_us.config, &us_geo).unwrap();

        let reloaded = ws.list_profiles().unwrap();
        let got_us = reloaded.iter().find(|p| p.id == p_us.id).unwrap();
        let got_jp = reloaded.iter().find(|p| p.id == p_jp.id).unwrap();
        assert_eq!(
            got_us.resolved_geo.as_ref().map(|g| g.country_code.as_str()),
            Some("US")
        );
        assert_eq!(
            got_us
                .proxy
                .as_ref()
                .and_then(|c| c.change_ip_url.as_deref()),
            Some("https://rotate.example/us")
        );
        assert!(got_jp.resolved_geo.is_none());
        assert!(
            got_jp
                .proxy
                .as_ref()
                .and_then(|c| c.change_ip_url.as_deref())
                .is_none()
        );

        // Editing a saved proxy's connection follows to its profile only, and drops the stale geo.
        let moved = ProxyConfig {
            host: "gw2.resi.example".to_string(),
            password: Some("pw2".to_string()),
            ..sp_us.config.clone()
        };
        assert_eq!(ws.repoint_profiles_proxy(&sp_us.config, &moved).unwrap(), 1);
        let reloaded = ws.list_profiles().unwrap();
        let got_us = reloaded.iter().find(|p| p.id == p_us.id).unwrap();
        let px = got_us.proxy.as_ref().unwrap();
        assert_eq!((px.host.as_str(), px.password.as_deref()), ("gw2.resi.example", Some("pw2")));
        assert!(got_us.resolved_geo.is_none());
        let got_jp = reloaded.iter().find(|p| p.id == p_jp.id).unwrap();
        assert_eq!(got_jp.proxy.as_ref().unwrap().host, "gw.resi.example");

        // 3. Atomic Workspace::clone_profiles copies saved cookies AND bookmarks
        let src_bms = vec![
            ("Shop".to_string(), "https://shop.example.com".to_string()),
            ("Ads".to_string(), "https://ads.example.com".to_string()),
        ];
        ws.write_bookmarks_checked(&p_us, &src_bms).unwrap();
        std::fs::write(
            ws.states_dir()
                .join(format!("bon_{}_prelaunch.json", p_us.short_id())),
            r#"{"cookies":[{"name":"sess","value":"ok"}]}"#,
        )
        .unwrap();
        let clones = ws.clone_profiles(&p_us, 2, Some("US Clone")).unwrap();
        assert_eq!(clones.len(), 2);
        assert_eq!(clones[0].name, "US Clone-01");
        assert!(
            ws.read_saved_cookies(&clones[0].short_id())
                .unwrap()
                .contains("\"sess\"")
        );
        assert_eq!(ws.read_bookmarks(&clones[0]), src_bms);
        assert_eq!(ws.read_bookmarks(&clones[1]), src_bms);
        assert!(
            system_app_data_dir()
                .to_string_lossy()
                .ends_with("com.bonlogin.app")
        );
        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn test_cascading_group_tag_delete_quick_meta_tsv_and_flow_crud() {
        let db = Database::open_in_memory().unwrap();

        // 1. Deleting a profile group clears `group_tag` (case-insensitively) on member profiles
        let mut p1 = Profile::new_default("Acc 1", PlatformType::MacOS);
        p1.group_tag = "TikTok-Shop".to_string();
        db.upsert_profile(&p1).unwrap();
        assert!(db.list_groups().unwrap().contains(&"TikTok-Shop".to_string()));
        db.delete_group("tiktok-shop").unwrap();
        assert!(!db.list_groups().unwrap().contains(&"TikTok-Shop".to_string()));
        assert_eq!(db.list_profiles().unwrap()[0].group_tag, "");

        // 2. Deleting a proxy tag clears `group_tag` on matching SavedProxies
        let sp = SavedProxy::new(
            "VN Proxy 1",
            "VN-ISP",
            ProxyConfig {
                protocol: ProxyProtocol::Http,
                host: "203.0.113.1".to_string(),
                port: 8080,
                username: None,
                password: None,
                change_ip_url: None,
            },
        );
        db.upsert_proxy(&sp).unwrap();
        assert!(db.list_tags().unwrap().contains(&"VN-ISP".to_string()));
        db.delete_tag("vn-isp").unwrap();
        assert!(!db.list_tags().unwrap().contains(&"VN-ISP".to_string()));
        assert_eq!(db.list_proxies().unwrap()[0].group_tag, "");

        // 3. update_profile_quick_meta updates notes, tags, and totp_secret in place
        db.update_profile_quick_meta(
            &p1.id,
            "  Updated campaign note  ",
            &["Live".to_string(), "2FA".to_string()],
            "  JBSWY3DPEHPK3PXP  ",
        )
        .unwrap();
        let updated = &db.list_profiles().unwrap()[0];
        assert_eq!(updated.notes, "Updated campaign note");
        assert_eq!(updated.tags, vec!["Live", "2FA"]);
        assert_eq!(updated.totp_secret, "JBSWY3DPEHPK3PXP");

        // 4. TSV (tab-delimited) import + JSON export to custom path + delete_flow
        let tsv = "name\tgroup\tos\tbrand\tproxy\ttotp_secret\ttags\tstartup_url\tnotes\n\
                   TSV Seller\tShopee\twindows\tedge\t1.2.3.4:8080\t\tWarmup\thttps://shopee.vn\tTab note";
        assert_eq!(db.import_profiles_table(crate::import::parse_text(tsv).unwrap()).unwrap().imported, 1);
        let json_out = db.backups_dir().join("custom_export.json");
        let (written_path, exported_json) = db.export_profiles_json_to(Some(&json_out)).unwrap();
        assert_eq!(written_path, json_out);
        assert!(exported_json.contains("TSV Seller"));

        let fl_path = db.flow_file_path("temp_flow").unwrap();
        let mut fl = crate::flows::AgentFlow {
            name: "temp_flow".to_string(),
            domain: "shopee.vn".to_string(),
            updated_at: 1,
            steps: vec![],
        };
        crate::flows::save_flow_to_path(&fl_path, &mut fl).unwrap();
        assert!(db.delete_flow("temp_flow").unwrap());
        assert!(!db.delete_flow("temp_flow").unwrap());
    }

    #[test]
    fn first_launch_pins_kernel_and_country_and_stale_editors_keep_them() {
        let db = Database::open_in_memory().unwrap();
        let stale = Profile::new_default("P", PlatformType::Windows);
        db.upsert_profile(&stale).unwrap();
        db.pin_after_launch(&stale.id, Some("chromium-148"), Some("us")).unwrap();
        db.pin_after_launch(&stale.id, Some("chromium-150"), Some("DE")).unwrap();
        db.upsert_profile(&stale).unwrap();
        let get = || db.list_profiles().unwrap().into_iter().find(|p| p.id == stale.id).unwrap();
        let mut p = get();
        assert_eq!((p.pinned_kernel(), p.locked_country()), (Some("chromium-148"), Some("US")));

        p.kernel = Profile::KERNEL_LATEST.to_string();
        p.set_country_lock("AUTO").unwrap();
        p.restore_tabs = true;
        db.upsert_profile(&p).unwrap();
        db.pin_after_launch(&p.id, Some("chromium-150"), Some("DE")).unwrap();
        let mut p = get();
        assert_eq!((p.pinned_kernel(), p.locked_country(), p.restore_tabs), (Some("chromium-150"), Some("DE"), true));
        p.set_country_lock("off").unwrap();
        db.upsert_profile(&p).unwrap();
        db.pin_after_launch(&p.id, None, Some("FR")).unwrap();
        assert_eq!(get().locked_country(), None);
        assert!(p.set_country_lock("USA").is_err());
    }

    #[test]
    fn profiles_with_history_are_pinned_by_the_migration() {
        let db = Database::open_in_memory().unwrap();
        for name in ["used", "fresh"] {
            db.upsert_profile(&Profile::new_default(name, PlatformType::MacOS)).unwrap();
        }
        db.conn
            .execute_batch(
                "ALTER TABLE profiles DROP COLUMN kernel; ALTER TABLE profiles DROP COLUMN home_country;
                 ALTER TABLE profiles DROP COLUMN restore_tabs;
                 UPDATE profiles SET geo_country = 'JP', proxy_host = 'h';
                 UPDATE profiles SET last_launched_at = 5 WHERE name = 'used';",
            )
            .unwrap();
        db.ensure_pin_schema().unwrap();
        let country = |name: &str| -> String {
            db.conn.query_row("SELECT home_country FROM profiles WHERE name = ?1", [name], |r| r.get(0)).unwrap()
        };
        assert_eq!((country("used").as_str(), country("fresh").as_str()), ("JP", ""));
    }

    #[test]
    fn templates_carry_settings_but_no_identity_or_secrets() {
        let db = Database::open_in_memory().unwrap();
        let mut src = Profile::new_default("Src", PlatformType::Windows);
        src.totp_secret = "SECRET".into();
        src.notes = "note".into();
        src.group_tag = "Ads".into();
        src.spoof_audio = false;
        src.proxy = ProxyConfig::parse_flexible("1.2.3.4:80:u:hunter2").unwrap();
        assert_eq!(db.save_template("My tpl", &src).unwrap(), "My_tpl");
        let raw = std::fs::read_to_string(db.root_dir().join("templates/My_tpl.json")).unwrap();
        assert!(!raw.contains("SECRET") && !raw.contains("hunter2") && !raw.contains(&src.id));
        assert_eq!(db.list_templates(), ["My_tpl"]);
        let t = db.load_template("My tpl").unwrap();
        let (a, b) = (Profile::from_template(&t, "A"), Profile::from_template(&t, "B"));
        assert!(a.id != b.id && a.seed != src.seed && a.proxy.is_none());
        assert_eq!((a.group_tag.as_str(), a.spoof_audio, a.os_platform), ("Ads", false, PlatformType::Windows));
        db.delete_template("My tpl").unwrap();
        assert!(db.load_template("My tpl").is_err());
    }

    #[test]
    fn test_window_bounds_atomic_persistence_and_validation() {
        let db = Workspace::open_in_memory().unwrap();
        let root = db.root_dir();
        assert_eq!(load_window_bounds_in(root), None);

        let saved = SavedWindowBounds {
            x: 120.0,
            y: 80.0,
            width: 1480.0,
            height: 880.0,
            maximized: false,
        };
        save_window_bounds_in(root, saved).unwrap();
        assert_eq!(load_window_bounds_in(root), Some(saved));

        // Undersized dimensions clamp up to the minimum desktop layout size
        let small = SavedWindowBounds {
            x: 40.0,
            y: 40.0,
            width: 600.0,
            height: 450.0,
            maximized: true,
        };
        save_window_bounds_in(root, small).unwrap();
        assert_eq!(
            load_window_bounds_in(root),
            Some(SavedWindowBounds {
                x: 40.0,
                y: 40.0,
                width: 980.0,
                height: 620.0,
                maximized: true,
            })
        );

        // Off-screen / NaN values are rejected without overwriting valid saved bounds
        let invalid = SavedWindowBounds {
            x: f32::NAN,
            y: 0.0,
            width: 1200.0,
            height: 800.0,
            maximized: false,
        };
        save_window_bounds_in(root, invalid).unwrap();
        assert_eq!(load_window_bounds_in(root).unwrap().width, 980.0);
    }
}
