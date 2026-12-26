//! Recurring flow runs. The app, `bon-login serve` and `bon-login schedule run` all tick the same table;
//! a due row is claimed with one UPDATE, so it never runs twice.
use crate::db::Database;
use crate::models::unix_now;
use anyhow::{Context, Result, bail};
use rusqlite::params;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MIN_INTERVAL_SECS: i64 = 60;
/// A run still marked `running` after this long belonged to a process that died.
const STALE_RUN_SECS: i64 = 6 * 3600;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Schedule {
    pub id: i64,
    pub flow: String,
    /// Profile id or name, `group:<name>` or `all`.
    pub target: String,
    /// `every 30m`, `every 6h`, `every 1d` or `daily 09:00` (local time).
    pub spec: String,
    pub enabled: bool,
    pub next_run_at: i64,
    pub last_run_at: Option<i64>,
    pub last_status: String,
}

enum Spec {
    Every(i64),
    Daily(String),
}

fn parse_spec(raw: &str) -> Result<Spec> {
    let clean = raw.trim().to_ascii_lowercase();
    match clean.split_once(char::is_whitespace) {
        Some(("every", span)) => {
            let span = span.trim();
            let unit = match span.chars().last() {
                Some('m') => 60,
                Some('h') => 3600,
                Some('d') => 86_400,
                _ => bail!("Interval must end in m, h or d, e.g. 'every 6h'"),
            };
            let n: i64 = span[..span.len() - 1].trim().parse().context("Interval must be a number, e.g. 'every 6h'")?;
            let secs = n.checked_mul(unit).filter(|s| (MIN_INTERVAL_SECS..=366 * 86_400).contains(s));
            Ok(Spec::Every(secs.context("Interval must be between 1 minute and 366 days")?))
        }
        Some(("daily", at)) => {
            let hm = at.trim().split_once(':').and_then(|(h, m)| Some((h.parse::<u8>().ok()?, m.parse::<u8>().ok()?)));
            match hm {
                Some((h, m)) if h < 24 && m < 60 => Ok(Spec::Daily(format!("{h:02}:{m:02}"))),
                _ => bail!("Time must be HH:MM, e.g. 'daily 09:00'"),
            }
        }
        _ => bail!("Schedule must be 'every <n>m|h|d' or 'daily HH:MM', got '{raw}'"),
    }
}

fn next_run(db: &Database, spec: &str, now: i64) -> Result<i64> {
    match parse_spec(spec)? {
        Spec::Every(secs) => Ok(now + secs),
        // SQLite already knows the local time zone and its DST changes.
        Spec::Daily(at) => {
            let local = |day: &str| -> Result<i64> {
                Ok(db.conn().query_row(
                    "SELECT CAST(strftime('%s', date(?1, 'unixepoch', 'localtime', ?2) || ' ' || ?3, 'utc') AS INTEGER)",
                    params![now, day, at],
                    |r| r.get(0),
                )?)
            };
            let today = local("+0 days")?;
            if today > now { Ok(today) } else { local("+1 day") }
        }
    }
}

pub fn list(db: &Database) -> Result<Vec<Schedule>> {
    let mut stmt = db.conn().prepare(
        "SELECT id, flow, target, spec, enabled, next_run_at, last_run_at, last_status FROM schedules ORDER BY id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(Schedule {
            id: r.get(0)?,
            flow: r.get(1)?,
            target: r.get(2)?,
            spec: r.get(3)?,
            enabled: r.get::<_, i64>(4)? != 0,
            next_run_at: r.get(5)?,
            last_run_at: r.get(6)?,
            last_status: r.get(7)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn add(db: &Database, flow: &str, target: &str, spec: &str) -> Result<i64> {
    let path = db.flow_file_path(flow)?;
    if !path.is_file() {
        bail!("Flow '{flow}' not found");
    }
    let profiles = db.list_profiles()?;
    crate::control::select_profiles_by_target(&profiles, &target_args(target))?;
    let next = next_run(db, spec, unix_now())?;
    db.conn().execute(
        "INSERT INTO schedules (flow, target, spec, next_run_at) VALUES (?1, ?2, ?3, ?4)",
        params![flow, target.trim(), spec.trim().to_ascii_lowercase(), next],
    )?;
    Ok(db.conn().last_insert_rowid())
}

pub fn remove(db: &Database, id: i64) -> Result<()> {
    if db.conn().execute("DELETE FROM schedules WHERE id = ?1", [id])? == 0 {
        bail!("No schedule with id {id}");
    }
    Ok(())
}

pub fn set_enabled(db: &Database, id: i64, enabled: bool) -> Result<()> {
    let spec: String = db
        .conn()
        .query_row("SELECT spec FROM schedules WHERE id = ?1", [id], |r| r.get(0))
        .with_context(|| format!("No schedule with id {id}"))?;
    // Counted from now: a schedule that slept for a week must not fire the moment it is switched on.
    let next = next_run(db, &spec, unix_now())?;
    db.conn().execute(
        "UPDATE schedules SET enabled = ?1, next_run_at = ?2 WHERE id = ?3",
        params![i64::from(enabled), next, id],
    )?;
    Ok(())
}

fn target_args(target: &str) -> Vec<String> {
    let t = target.trim();
    match t.strip_prefix("group:") {
        Some(g) => vec!["--group".to_string(), g.trim().to_string()],
        None if t.eq_ignore_ascii_case("all") => vec!["--all".to_string()],
        None => vec![t.to_string()],
    }
}

/// Takes every due schedule and moves it to its next slot. Missed slots collapse into one run, and a
/// schedule whose previous run is still going skips this one.
fn claim_due(db: &Database, now: i64) -> Result<Vec<Schedule>> {
    let mut out = Vec::new();
    for s in list(db)?.into_iter().filter(|s| s.enabled && s.next_run_at <= now) {
        let next = next_run(db, &s.spec, now)?;
        let busy = s.last_status == "running" && s.last_run_at.is_some_and(|t| now - t < STALE_RUN_SECS);
        let sql = if busy {
            "UPDATE schedules SET next_run_at = ?1 WHERE id = ?2 AND next_run_at = ?3 AND enabled = 1 AND ?4 = ?4"
        } else {
            "UPDATE schedules SET next_run_at = ?1, last_run_at = ?4, last_status = 'running'
             WHERE id = ?2 AND next_run_at = ?3 AND enabled = 1"
        };
        let claimed = db.conn().execute(sql, params![next, s.id, s.next_run_at, now])? == 1;
        if claimed && !busy {
            out.push(s);
        }
    }
    Ok(out)
}

fn run_one(root: &Path, s: &Schedule) -> Result<()> {
    let db = Database::open_at(root)?;
    let args = target_args(&s.target);
    let (targets, _) = crate::control::select_profiles_by_target(&db.list_profiles()?, &args)?;
    let idle: Vec<_> = targets.into_iter().filter(|p| db.probe_live_runtime(&p.id).is_none()).collect();
    let out = crate::platform::command(std::env::current_exe()?)
        .env("BONLOGIN_DATA_DIR", root)
        .args(["flow", "run", &s.flow])
        .args(&args)
        .output()?;
    // Nobody is there to close the browsers this run opened; ones that were already open stay.
    for p in idle {
        crate::launcher::stop_external_runtime_in(root, &p.id, &p.short_id());
    }
    if !out.status.success() {
        let raw = if out.stderr.is_empty() { &out.stdout } else { &out.stderr };
        let text = String::from_utf8_lossy(raw);
        let msg = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| Some(v.get("error").or_else(|| v.pointer("/failure/error"))?.as_str()?.to_string()))
            .unwrap_or_else(|| text.trim().to_string());
        bail!("{}", msg.chars().take(300).collect::<String>());
    }
    Ok(())
}

fn tick(root: &Path) -> Result<()> {
    let db = Database::open_at(root)?;
    for s in claim_due(&db, unix_now())? {
        let root = root.to_path_buf();
        std::thread::spawn(move || {
            let status = match run_one(&root, &s) {
                Ok(()) => "ok".to_string(),
                Err(e) => format!("failed: {e:#}"),
            };
            if let Ok(db) = Database::open_at(&root) {
                let _ = db.conn().execute("UPDATE schedules SET last_status = ?1 WHERE id = ?2", params![status, s.id]);
            }
        });
    }
    Ok(())
}

/// Ticks forever. Schedules only fire while BonLogin (or `serve` / `schedule run`) is open.
pub fn run_loop(root: &Path) -> ! {
    loop {
        if let Err(e) = tick(root) {
            eprintln!("schedule: {e:#}");
        }
        std::thread::sleep(Duration::from_secs(15));
    }
}

pub fn spawn_runner(root: PathBuf) {
    std::thread::spawn(move || run_loop(&root));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs_are_validated_and_daily_uses_local_time() {
        let db = Database::open_in_memory().unwrap();
        assert_eq!(next_run(&db, "every 90m", 1000).unwrap(), 1000 + 5400);
        for bad in ["", "every", "every 5", "every 0m", "every -1h", "every 5é", "daily 25:00", "daily 9", "hourly 1h"] {
            assert!(parse_spec(bad).is_err(), "{bad}");
        }
        let now = 1_790_000_000;
        let next = next_run(&db, "daily 09:05", now).unwrap();
        assert!(next > now && next - now <= 25 * 3600);
        let hm: String = db
            .conn()
            .query_row("SELECT strftime('%H:%M', ?1, 'unixepoch', 'localtime')", [next], |r| r.get(0))
            .unwrap();
        assert_eq!(hm, "09:05");
        assert!(next_run(&db, "daily 09:05", next).unwrap() > next);
    }

    #[test]
    fn due_rows_are_claimed_once_and_never_overlap() {
        let db = Database::open_in_memory().unwrap();
        db.conn()
            .execute("INSERT INTO schedules (flow, target, spec, next_run_at) VALUES ('f', 'all', 'every 1h', 100)", [])
            .unwrap();
        assert!(claim_due(&db, 99).unwrap().is_empty());
        assert_eq!(claim_due(&db, 100_000).unwrap().len(), 1, "a week of missed slots is one run");
        assert!(claim_due(&db, 100_000).unwrap().is_empty());
        assert!(claim_due(&db, 103_600).unwrap().is_empty(), "previous run still going");
        assert_eq!(list(&db).unwrap()[0].next_run_at, 107_200);
        db.conn().execute("UPDATE schedules SET last_status = 'ok'", []).unwrap();
        assert_eq!(claim_due(&db, 107_200).unwrap().len(), 1);
        set_enabled(&db, 1, false).unwrap();
        assert!(claim_due(&db, i64::MAX / 2).unwrap().is_empty());
        assert!(remove(&db, 9).is_err());
    }
}
