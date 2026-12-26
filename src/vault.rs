//! Saved website logins per profile. Passwords are AES-256-GCM encrypted with a key held by the macOS
//! Keychain or Windows DPAPI, so a copied database or backup does not reveal them.
use crate::db::Database;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use rusqlite::{OptionalExtension, params};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SiteAccount {
    pub site: String,
    pub username: String,
}

/// What the login page needs. No `Debug` on purpose: it holds the password.
pub struct Credential {
    pub username: String,
    pub password: String,
}

/// `https://www.Facebook.com/login` -> `facebook.com`.
pub fn normalize_site(raw: &str) -> Result<String> {
    let raw = raw.trim();
    let url = if raw.contains("://") { raw.to_string() } else { format!("https://{raw}") };
    let host = reqwest::Url::parse(&url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_end_matches('.').to_string()))
        .ok_or_else(|| anyhow!("'{raw}' is not a website, e.g. facebook.com"))?;
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    // A bare suffix such as `com` would hand the password to every site under it.
    if host != "localhost" && !host.contains('.') {
        bail!("'{raw}' is not a full website name, e.g. facebook.com");
    }
    Ok(host)
}

fn site_matches(site: &str, host: &str) -> bool {
    host == site || host.strip_suffix(site).is_some_and(|rest| rest.ends_with('.'))
}

fn cipher(key: &[u8; 32]) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(|_| anyhow!("Bad vault key"))?))
}

/// Ties a stored password to its row, so it cannot be moved to another site or profile.
fn row_aad(profile_id: &str, site: &str, username: &str) -> Aad<Vec<u8>> {
    Aad::from(format!("{profile_id}\n{site}\n{username}").into_bytes())
}

fn seal(key: &[u8; 32], aad: Aad<Vec<u8>>, secret: &str) -> Result<String> {
    let nonce: [u8; NONCE_LEN] = rand::random();
    let mut data = secret.as_bytes().to_vec();
    cipher(key)?
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), aad, &mut data)
        .map_err(|_| anyhow!("Could not encrypt the password"))?;
    Ok(B64.encode([&nonce[..], &data].concat()))
}

fn open(key: &[u8; 32], aad: Aad<Vec<u8>>, sealed: &str) -> Result<String> {
    let fail = || anyhow!("A saved password cannot be decrypted with this computer's key. Remove the login and add it again");
    let raw = B64.decode(sealed).map_err(|_| fail())?;
    let (nonce, data) = raw.split_at_checked(NONCE_LEN).ok_or_else(fail)?;
    let mut data = data.to_vec();
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| fail())?;
    let plain = cipher(key)?.open_in_place(nonce, aad, &mut data).map_err(|_| fail())?;
    Ok(String::from_utf8(plain.to_vec())?)
}

#[cfg(test)]
fn load_key(_create: bool) -> Result<Option<[u8; 32]>> {
    Ok(Some([7; 32]))
}
#[cfg(not(test))]
fn load_key(create: bool) -> Result<Option<[u8; 32]>> {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    if let Some(k) = KEY.get() {
        return Ok(Some(*k));
    }
    let key = crate::platform::vault_key(create)?;
    Ok(key.map(|k| *KEY.get_or_init(|| k)))
}

impl Database {
    pub fn list_accounts(&self, profile_id: &str) -> Result<Vec<SiteAccount>> {
        let mut stmt = self
            .conn()
            .prepare_cached("SELECT site, username FROM profile_accounts WHERE profile_id = ?1 ORDER BY site, username")?;
        let rows = stmt.query_map([profile_id], |r| Ok(SiteAccount { site: r.get(0)?, username: r.get(1)? }))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Saves a login, replacing the password when the site and username are already there.
    pub fn save_account(&self, profile_id: &str, site: &str, username: &str, password: &str) -> Result<SiteAccount> {
        let site = normalize_site(site)?;
        let username = username.trim().to_string();
        if username.is_empty() || password.is_empty() {
            bail!("A saved login needs a username and a password");
        }
        let any: bool = self.conn().query_row("SELECT EXISTS(SELECT 1 FROM profile_accounts)", [], |r| r.get(0))?;
        // A fresh key next to existing rows would hide that the old passwords are gone.
        let key = load_key(!any)?.context(MISSING_KEY)?;
        let sealed = seal(&key, row_aad(profile_id, &site, &username), password)?;
        self.conn().execute(
            "INSERT INTO profile_accounts (profile_id, site, username, secret) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(profile_id, site, username) DO UPDATE SET secret = excluded.secret",
            params![profile_id, site, username, sealed],
        )?;
        Ok(SiteAccount { site, username })
    }

    /// Removes one login, or every login of the site when `username` is `None`. Returns how many went.
    pub fn remove_account(&self, profile_id: &str, site: &str, username: Option<&str>) -> Result<usize> {
        Ok(self.conn().execute(
            "DELETE FROM profile_accounts WHERE profile_id = ?1 AND site = ?2 AND (?3 IS NULL OR username = ?3)",
            params![profile_id, normalize_site(site)?, username.map(str::trim)],
        )?)
    }

    /// The login for a page on `host`, the most specific site first. `username` picks one of several.
    pub fn credential_for_host(&self, profile_id: &str, host: &str, username: Option<&str>) -> Result<Credential> {
        let mut hits: Vec<SiteAccount> = self
            .list_accounts(profile_id)?
            .into_iter()
            .filter(|a| site_matches(&a.site, host) && username.is_none_or(|u| u == a.username))
            .collect();
        let best = hits.iter().map(|a| a.site.len()).max().unwrap_or(0);
        hits.retain(|a| a.site.len() == best);
        let account = match hits.as_slice() {
            [] => bail!("No saved login for {host} on this profile"),
            [one] => one,
            many => {
                let names: Vec<&str> = many.iter().map(|a| a.username.as_str()).collect();
                bail!("{host} has several saved logins ({}). Choose one with --user", names.join(", "))
            }
        };
        let sealed: Option<String> = self
            .conn()
            .query_row(
                "SELECT secret FROM profile_accounts WHERE profile_id = ?1 AND site = ?2 AND username = ?3",
                params![profile_id, account.site, account.username],
                |r| r.get(0),
            )
            .optional()?;
        let key = load_key(false)?.context(MISSING_KEY)?;
        let password = open(&key, row_aad(profile_id, &account.site, &account.username), &sealed.context("Login was removed")?)?;
        Ok(Credential { username: account.username.clone(), password })
    }
}

const MISSING_KEY: &str = "The key for saved logins is missing on this computer, so their passwords are lost. \
                           Remove every saved login, then add them again";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logins_are_encrypted_scoped_and_removed_with_the_profile() {
        let db = Database::open_in_memory().unwrap();
        let p = crate::models::Profile::new_default("V", crate::models::PlatformType::HOST);
        db.upsert_profile(&p).unwrap();
        db.save_account(&p.id, "https://www.Example.com/login", " bob ", "old").unwrap();
        db.save_account(&p.id, "example.com", "bob", "s3cret").unwrap();
        assert_eq!(db.list_accounts(&p.id).unwrap(), [SiteAccount { site: "example.com".into(), username: "bob".into() }]);
        let raw: String = db.conn().query_row("SELECT secret FROM profile_accounts", [], |r| r.get(0)).unwrap();
        assert!(!raw.contains("s3cret") && !String::from_utf8_lossy(&B64.decode(&raw).unwrap()).contains("s3cret"));

        let get = |host: &str, user: Option<&str>| db.credential_for_host(&p.id, host, user).map(|c| c.password);
        assert_eq!(get("example.com", None).unwrap(), "s3cret");
        assert_eq!(get("accounts.example.com", None).unwrap(), "s3cret");
        for bad in ["evil-example.com", "example.com.evil.io", "ample.com", ""] {
            assert!(get(bad, None).is_err(), "{bad}");
        }
        assert!(db.credential_for_host("other-profile", "example.com", None).is_err());

        db.save_account(&p.id, "example.com", "amy", "x").unwrap();
        assert!(get("example.com", None).is_err_and(|e| e.to_string().contains("--user")));
        assert_eq!(get("example.com", Some("amy")).unwrap(), "x");
        db.save_account(&p.id, "shop.example.com", "sub", "y").unwrap();
        assert_eq!(get("shop.example.com", None).unwrap(), "y");

        // A password copied onto another row must not decrypt.
        db.conn().execute("UPDATE profile_accounts SET secret = ?1 WHERE username = 'amy'", [raw]).unwrap();
        assert!(get("example.com", Some("amy")).is_err());

        for bad in ["com", "", "not a site"] {
            assert!(normalize_site(bad).is_err(), "{bad}");
        }
        assert_eq!(db.remove_account(&p.id, "example.com", Some("amy")).unwrap(), 1);
        db.delete_profile(&p.id).unwrap();
        assert!(db.list_accounts(&p.id).unwrap().is_empty());
    }
}
