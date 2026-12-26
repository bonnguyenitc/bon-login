//! Reads profile tables exported by BonLogin, AdsPower, BitBrowser and spreadsheets (`.xlsx`, CSV, TSV,
//! AdsPower `.txt`) into rows, and maps their column names onto BonLogin's fields.
use anyhow::{Context, Result, bail};
use regex::Regex;
use std::collections::HashMap;
use std::path::Path;

const MAX_IMPORT_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_XLSX_UNZIPPED_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Default, serde::Serialize)]
pub struct ImportReport {
    pub imported: usize,
    pub ids: Vec<String>,
    pub with_cookies: usize,
    pub saved_logins: usize,
    /// Rows whose password was left out because the table does not say which website it is for.
    pub logins_without_site: usize,
    pub ignored_columns: Vec<String>,
}

/// Column order of a table without a header row.
const POSITIONAL: [&str; 9] = ["name", "group", "os", "brand", "proxy", "totp", "tags", "url", "notes"];

/// Header names (lowercase, without spaces, `_`, `-`) that other tools use for each field.
const ALIASES: &[(&str, &[&str])] = &[
    ("name", &["name", "profilename", "windowname", "browsername", "窗口名称", "环境名称", "浏览器名称", "名称"]),
    ("fallback_name", &["accid", "id", "userid", "serialnumber", "序号", "环境编号", "窗口编号"]),
    ("group", &["group", "groupname", "folder", "分组", "分组名称", "所属分组"]),
    ("os", &["os", "ostype", "system", "操作系统", "系统"]),
    ("ua", &["ua", "useragent"]),
    ("brand", &["brand", "browser"]),
    ("proxy", &["proxy", "proxyurl", "proxyinfo", "proxyconfig", "代理", "代理信息"]),
    ("proxy_type", &["proxytype", "proxyprotocol", "protocol", "代理类型", "代理协议", "代理方式"]),
    ("proxy_host", &["proxyhost", "proxyip", "host", "代理主机", "代理地址"]),
    ("proxy_port", &["proxyport", "port", "代理端口", "端口"]),
    ("proxy_user", &["proxyuser", "proxyusername", "proxyaccount", "代理账号", "代理用户名"]),
    ("proxy_pass", &["proxypass", "proxypassword", "代理密码"]),
    ("proxy_id", &["proxyid", "代理编号"]),
    ("totp", &["totpsecret", "totp", "2fa", "2fasecret", "fakey", "2fa密钥", "密钥"]),
    ("tags", &["tags", "tag", "标签"]),
    ("url", &["startupurl", "startupurls", "url", "urls", "tab", "tabs", "openurls", "平台网址", "网址", "打开网址"]),
    ("site", &["platform", "domainname", "site", "website", "平台", "账号平台"]),
    ("username", &["username", "account", "login", "email", "账号", "用户名"]),
    ("password", &["password", "pass", "pwd", "密码", "账号密码"]),
    ("cookies", &["cookie", "cookies"]),
    ("notes", &["notes", "note", "remark", "remarks", "备注"]),
];

fn field_for_header(raw: &str) -> Option<&'static str> {
    let key: String = raw
        .trim_start_matches('\u{feff}')
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_' && *c != '-')
        .flat_map(char::to_lowercase)
        .collect();
    ALIASES.iter().find(|(_, names)| names.contains(&key.as_str())).map(|(f, _)| *f)
}

pub type Fields = HashMap<&'static str, String>;

/// Rows keyed by field, each with its 1-based number in the source, plus the headers nothing uses.
pub fn map_rows(rows: Vec<Vec<String>>) -> (Vec<(usize, Fields)>, Vec<String>) {
    let mut ignored = Vec::new();
    let mapped: Vec<Option<&'static str>> = rows
        .first()
        .map(|h| h.iter().map(|c| field_for_header(c)).collect())
        .unwrap_or_default();
    // One hit can be a coincidence (a profile named "Tag"), unless it is the documented first column.
    let has_header = mapped.iter().flatten().count() >= 2 || mapped.first() == Some(&Some("name"));
    let columns: Vec<Option<&'static str>> = if has_header {
        ignored = rows[0].iter().zip(&mapped).filter(|(h, f)| f.is_none() && !h.is_empty()).map(|(h, _)| h.clone()).collect();
        mapped
    } else {
        POSITIONAL.iter().copied().map(Some).collect()
    };
    let out = rows
        .into_iter()
        .enumerate()
        .skip(usize::from(has_header))
        .map(|(i, cells)| {
            let mut fields = Fields::new();
            for (field, cell) in columns.iter().zip(cells) {
                if let Some(f) = field
                    && !cell.trim().is_empty()
                {
                    // Two columns for one field: the first one that has a value wins.
                    fields.entry(f).or_insert_with(|| cell.trim().to_string());
                }
            }
            (i + 1, fields)
        })
        .collect();
    (out, ignored)
}

pub fn read_table(path: &Path) -> Result<Vec<Vec<String>>> {
    let len = std::fs::metadata(path).with_context(|| format!("Failed to read {}", path.display()))?.len();
    if len > MAX_IMPORT_FILE_BYTES {
        bail!("Import file is larger than {} MB", MAX_IMPORT_FILE_BYTES >> 20);
    }
    let bytes = std::fs::read(path).with_context(|| format!("Failed to read {}", path.display()))?;
    if bytes.starts_with(b"PK") {
        return read_xlsx(path);
    }
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        bail!("Old .xls files are not supported. Save the sheet as .xlsx or .csv first");
    }
    parse_text(std::str::from_utf8(&bytes).context("The file is not UTF-8 text. Save it as CSV UTF-8")?)
}

pub fn parse_text(raw: &str) -> Result<Vec<Vec<String>>> {
    let raw = raw.trim_start_matches('\u{feff}');
    if let Some(rows) = parse_adspower_txt(raw) {
        return Ok(rows);
    }
    let delim = if raw.lines().find(|l| !l.trim().is_empty()).is_some_and(|l| l.contains('\t')) { '\t' } else { ',' };
    let mut rows = Vec::new();
    let mut record = String::new();
    for line in raw.lines() {
        if record.is_empty() && line.trim().is_empty() {
            continue;
        }
        if !record.is_empty() {
            record.push('\n');
        }
        record.push_str(line);
        // An odd number of quotes means a quoted cell goes on in the next line.
        if record.matches('"').count() % 2 == 0 {
            rows.push(crate::flows::split_csv_line(&std::mem::take(&mut record), delim));
        }
    }
    if !record.is_empty() {
        bail!("A quoted cell is never closed: {}...", record.chars().take(40).collect::<String>());
    }
    Ok(rows)
}

/// AdsPower's `.txt` export: `key=value` lines, profiles separated by a line of `*`.
fn parse_adspower_txt(raw: &str) -> Option<Vec<Vec<String>>> {
    let is_separator = |l: &str| l.len() >= 4 && l.chars().all(|c| c == '*');
    let first = raw.lines().map(str::trim).find(|l| !l.is_empty() && !is_separator(l))?;
    let key_of = |l: &str| l.split_once('=').map(|(k, _)| k.trim().to_ascii_lowercase());
    if !raw.lines().any(|l| is_separator(l.trim())) || field_for_header(&key_of(first)?).is_none() {
        return None;
    }
    let mut header: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<String>> = vec![Vec::new()];
    for line in raw.lines().map(str::trim) {
        if is_separator(line) {
            rows.push(Vec::new());
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim().to_ascii_lowercase();
        let col = header.iter().position(|h| *h == k).unwrap_or_else(|| {
            header.push(k);
            header.len() - 1
        });
        let row = rows.last_mut()?;
        row.resize(row.len().max(col + 1), String::new());
        row[col] = v.trim().to_string();
    }
    rows.retain(|r| r.iter().any(|c| !c.is_empty()));
    rows.insert(0, header);
    Some(rows)
}

fn xml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';') else { break };
        let entity = &rest[1..end];
        let ch = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .map(|h| u32::from_str_radix(h, 16))
                .or_else(|| entity.strip_prefix('#').map(str::parse))
                .and_then(|n| n.ok())
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => out.push(c),
            None => out.push_str(&rest[..=end]),
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

/// `AB12` -> 27.
fn column_index(cell_ref: &str) -> Option<usize> {
    let mut n = 0usize;
    for c in cell_ref.chars().take_while(char::is_ascii_alphabetic) {
        n = n.checked_mul(26)?.checked_add(c.to_ascii_uppercase() as usize - 'A' as usize + 1)?;
    }
    n.checked_sub(1).filter(|i| *i < 1024)
}

struct TempDir(std::path::PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// shortcut: reads `sheet1.xml`, which is the first sheet unless tabs were reordered; follow workbook.xml if that bites.
fn read_xlsx(path: &Path) -> Result<Vec<Vec<String>>> {
    crate::extensions::ensure_unzipped_size_within(path, MAX_XLSX_UNZIPPED_BYTES)?;
    let dir = TempDir(std::env::temp_dir().join(format!("bonlogin-xlsx-{}", uuid::Uuid::new_v4())));
    std::fs::create_dir_all(&dir.0)?;
    if !crate::platform::unzip(path, &dir.0)? {
        bail!("Invalid or corrupted .xlsx file");
    }
    let sheet = std::fs::read_to_string(dir.0.join("xl/worksheets/sheet1.xml")).context("The .xlsx file has no readable sheet")?;
    let shared = std::fs::read_to_string(dir.0.join("xl/sharedStrings.xml")).unwrap_or_default();
    parse_sheet(&sheet, &shared)
}

fn parse_sheet(sheet: &str, shared: &str) -> Result<Vec<Vec<String>>> {
    let text = Regex::new(r"(?s)<(?:\w+:)?t(?:\s[^>]*)?>(.*?)</(?:\w+:)?t>")?;
    let joined = |xml: &str| text.captures_iter(xml).map(|c| xml_text(&c[1])).collect::<String>();
    let shared: Vec<String> =
        Regex::new(r"(?s)<(?:\w+:)?si>(.*?)</(?:\w+:)?si>")?.captures_iter(shared).map(|c| joined(&c[1])).collect();
    let row_re = Regex::new(r"(?s)<(?:\w+:)?row\b[^>]*[^/>]>(.*?)</(?:\w+:)?row>|<(?:\w+:)?row>(.*?)</(?:\w+:)?row>")?;
    let cell_re = Regex::new(r"(?s)<(?:\w+:)?c\b([^>]*?)(?:/>|>(.*?)</(?:\w+:)?c>)")?;
    let ref_re = Regex::new(r#"\br="([A-Za-z]+)\d+""#)?;
    let type_re = Regex::new(r#"\bt="(\w+)""#)?;
    let value_re = Regex::new(r"(?s)<(?:\w+:)?v>(.*?)</(?:\w+:)?v>")?;

    let mut rows = Vec::new();
    for row in row_re.captures_iter(sheet) {
        let body = row.get(1).or_else(|| row.get(2)).map_or("", |m| m.as_str());
        let mut cells: Vec<String> = Vec::new();
        for c in cell_re.captures_iter(body) {
            let col = ref_re.captures(&c[1]).map_or(Some(cells.len()), |r| column_index(&r[1]));
            let (Some(col), Some(inner)) = (col, c.get(2)) else { continue };
            let value = value_re.captures(inner.as_str()).map(|v| xml_text(&v[1])).unwrap_or_default();
            let value = match type_re.captures(&c[1]).map(|t| t[1].to_string()).as_deref() {
                Some("s") => value.trim().parse::<usize>().ok().and_then(|i| shared.get(i).cloned()).unwrap_or_default(),
                Some("inlineStr") => joined(inner.as_str()),
                Some(_) => value,
                None => plain_number(&value),
            };
            cells.resize(cells.len().max(col + 1), String::new());
            cells[col] = value.trim().to_string();
        }
        if cells.iter().any(|c| !c.is_empty()) {
            rows.push(cells);
        }
    }
    Ok(rows)
}

/// Excel stores long ids as `1.00012345678901E+14` and ports as `8080.0`.
fn plain_number(raw: &str) -> String {
    match raw.trim().parse::<f64>() {
        Ok(n) if n.fract() == 0.0 && n.abs() < 1e15 && raw.contains(['.', 'E', 'e']) => format!("{n:.0}"),
        _ => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use crate::models::{PlatformType, ProxyProtocol};

    #[test]
    fn adspower_txt_becomes_ready_profiles() {
        let raw = "acc_id=12\nid=k1abc\nname=Shop One\ngroup=US\nplatform=facebook.com\nusername=amy@x.io\npassword=p=ss\nfakey=JBSWY3DPEHPK3PXP\n\
                   cookie=[{\"name\":\"c_user\",\"value\":\"1\",\"domain\":\".facebook.com\",\"path\":\"/\"}]\nproxytype=socks5\nproxy=1.2.3.4:1080:u:pw\n\
                   ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64)\ncountrycode=us\n****************\nacc_id=13\nname=\nproxytype=noproxy\nproxy=\n";
        let root = std::env::temp_dir().join(format!("bon_imp_{}", rand::random::<u32>()));
        let db = Database::open_at(&root).unwrap();
        let r = db.import_profiles_table(parse_text(raw).unwrap()).unwrap();
        assert_eq!((r.imported, r.with_cookies, r.saved_logins), (2, 1, 1));
        assert_eq!(r.ignored_columns, ["countrycode"]);
        let all = db.list_profiles().unwrap();
        let p = all.iter().find(|p| p.name == "Shop One").unwrap();
        let px = p.proxy.as_ref().unwrap();
        assert_eq!((px.protocol, px.port, px.password.as_deref()), (ProxyProtocol::Socks5, 1080, Some("pw")));
        assert_eq!((p.os_platform, p.totp_secret.as_str()), (PlatformType::Windows, "JBSWY3DPEHPK3PXP"));
        assert_eq!(db.credential_for_host(&p.id, "www.facebook.com", None).unwrap().password, "p=ss");
        assert!(db.read_prelaunch_cookies(&p.short_id()).contains("c_user"));
        assert!(all.iter().any(|p| p.name == "13" && p.proxy.is_none()));

        // A proxy the table only points at must stop the import, not launch on the real IP later.
        let lost = parse_text("name,proxytype,proxyid\nA,http,77").unwrap();
        assert!(db.import_profiles_table(lost).unwrap_err().to_string().contains("row 2"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn xlsx_cells_and_quoted_newlines() {
        let shared = r#"<sst><si><t>name</t></si><si><r><t>Shop &amp; </t></r><r><t xml:space="preserve">Co</t></r></si></sst>"#;
        let sheet = r#"<sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>proxy_port</t></is></c></row>
            <row r="2" spans="1:3"><c r="A2" t="s"><v>1</v></c><c r="B2" s="1"/><c r="C2"><v>8080.0</v></c></row><row r="3"/></sheetData>"#;
        assert_eq!(parse_sheet(sheet, shared).unwrap(), [vec!["name", "", "proxy_port"], vec!["Shop & Co", "", "8080"]]);
        assert_eq!(plain_number("1.00012345678901E+14"), "100012345678901");
        assert_eq!((column_index("AB12"), column_index("ZZZZZZZZZZZZZZZ1")), (Some(27), None));
        assert_eq!(parse_text("name,notes\nA,\"l1\nl2\"\n").unwrap()[1], ["A", "l1\nl2"]);
        assert!(parse_text("name,notes\nA,\"open").is_err());
    }
}
