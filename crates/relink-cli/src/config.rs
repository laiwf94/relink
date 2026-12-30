//! Where the API key from `login` is kept: `credentials.json` in
//! `$RELINK_CONFIG_DIR`, else `$XDG_CONFIG_HOME/relink`, else
//! `~/.config/relink`, readable by its owner only.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::Env;

#[derive(Debug, Clone, PartialEq)]
pub struct Credentials {
    pub server: String,
    pub api_key: String,
    pub key_id: i64,
    pub workspace_id: i64,
    pub member: String,
    pub scope: String,
    /// RFC 3339.
    pub expires_at: String,
}

impl Credentials {
    fn to_json(&self) -> Value {
        json!({
            "server": self.server,
            "api_key": self.api_key,
            "key_id": self.key_id,
            "workspace_id": self.workspace_id,
            "member": self.member,
            "scope": self.scope,
            "expires_at": self.expires_at,
        })
    }

    fn from_json(v: &Value) -> Option<Credentials> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        let i = |k: &str| v.get(k).and_then(Value::as_i64);
        Some(Credentials {
            server: s("server")?,
            api_key: s("api_key")?,
            key_id: i("key_id")?,
            workspace_id: i("workspace_id")?,
            member: s("member")?,
            scope: s("scope")?,
            expires_at: s("expires_at")?,
        })
    }
}

pub fn dir(env: &Env) -> Option<PathBuf> {
    let get = |k: &str| (env.get)(k).filter(|v| !v.is_empty());
    if let Some(d) = get("RELINK_CONFIG_DIR") {
        return Some(PathBuf::from(d));
    }
    if let Some(d) = get("XDG_CONFIG_HOME") {
        return Some(Path::new(&d).join("relink"));
    }
    get("HOME").map(|h| Path::new(&h).join(".config").join("relink"))
}

pub fn path(env: &Env) -> Result<PathBuf, String> {
    dir(env)
        .map(|d| d.join("credentials.json"))
        .ok_or_else(|| "no place to keep credentials: set HOME or RELINK_CONFIG_DIR".to_owned())
}

/// The stored credentials; None if there are none.
pub fn load(env: &Env) -> Result<Option<Credentials>, String> {
    let p = path(env)?;
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("reading {}: {e}", p.display())),
    };
    let v: Value = serde_json::from_str(&text)
        .map_err(|e| format!("{} is not valid JSON: {e}", p.display()))?;
    Credentials::from_json(&v).map(Some).ok_or_else(|| {
        format!(
            "{} is missing fields; run relink-cli login again",
            p.display()
        )
    })
}

/// Writes the credentials through a file only the owner can read, renamed
/// into place so a crash never leaves half a key.
pub fn save(env: &Env, creds: &Credentials) -> Result<PathBuf, String> {
    let p = path(env)?;
    let dir = p.parent().expect("credentials.json has a directory");
    std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let tmp = dir.join(format!(".credentials.{}.tmp", std::process::id()));
    let mut text = serde_json::to_string_pretty(&creds.to_json()).expect("JSON");
    text.push('\n');
    write_private(&tmp, text.as_bytes()).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &p).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("writing {}: {e}", p.display())
    })?;
    Ok(p)
}

/// Removes the stored credentials; false if there were none.
pub fn remove(env: &Env) -> Result<bool, String> {
    let p = path(env)?;
    match std::fs::remove_file(&p) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("removing {}: {e}", p.display())),
    }
}

#[cfg(unix)]
fn write_private(p: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(p)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(not(unix))]
fn write_private(p: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(p, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(vars: &[(&str, &str)]) -> Env {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Env::from_map(map)
    }

    pub fn scratch() -> PathBuf {
        let mut b = [0u8; 6];
        getrandom::fill(&mut b).unwrap();
        let name: String = b.iter().map(|x| format!("{x:02x}")).collect();
        std::env::temp_dir().join(format!("relink-cli-test-{name}"))
    }

    #[test]
    fn the_directory_follows_the_environment() {
        assert_eq!(
            dir(&env(&[("RELINK_CONFIG_DIR", "/c"), ("HOME", "/h")])),
            Some(PathBuf::from("/c"))
        );
        assert_eq!(
            dir(&env(&[("XDG_CONFIG_HOME", "/x"), ("HOME", "/h")])),
            Some(PathBuf::from("/x/relink"))
        );
        assert_eq!(
            dir(&env(&[("XDG_CONFIG_HOME", ""), ("HOME", "/h")])),
            Some(PathBuf::from("/h/.config/relink"))
        );
        assert_eq!(dir(&env(&[])), None);
        assert!(path(&env(&[])).unwrap_err().contains("set HOME"));
        assert!(load(&env(&[])).is_err());
        assert!(remove(&env(&[])).is_err());
    }

    #[test]
    fn saved_privately_loaded_and_removed() {
        let d = scratch();
        let e = env(&[("RELINK_CONFIG_DIR", d.join("nested").to_str().unwrap())]);
        assert_eq!(load(&e), Ok(None));
        assert_eq!(remove(&e), Ok(false));
        let creds = Credentials {
            server: "https://r.example.com/".into(),
            api_key: "rlk_x".into(),
            key_id: 7,
            workspace_id: 3,
            member: "ada".into(),
            scope: "links:read".into(),
            expires_at: "2027-04-04T00:00:00Z".into(),
        };
        let p = save(&e, &creds).unwrap();
        assert_eq!(load(&e), Ok(Some(creds.clone())));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Overwritten in place; no temporary file left behind.
        save(&e, &creds).unwrap();
        assert_eq!(std::fs::read_dir(p.parent().unwrap()).unwrap().count(), 1);

        std::fs::write(&p, "{").unwrap();
        assert!(load(&e).unwrap_err().contains("not valid JSON"));
        std::fs::write(&p, "{\"server\":\"x\"}").unwrap();
        assert!(load(&e).unwrap_err().contains("missing fields"));
        assert_eq!(remove(&e), Ok(true));
        assert_eq!(load(&e), Ok(None));

        // A directory where the file should be cannot be read or written.
        std::fs::create_dir_all(&p).unwrap();
        assert!(load(&e).unwrap_err().starts_with("reading"));
        assert!(save(&e, &creds).unwrap_err().starts_with("writing"));
        assert!(remove(&e).unwrap_err().starts_with("removing"));
        // A file where the directory should be.
        let blocked = env(&[("RELINK_CONFIG_DIR", p.join("x").join("y").to_str().unwrap())]);
        std::fs::remove_dir(&p).unwrap();
        std::fs::write(&p, "").unwrap();
        assert!(save(&blocked, &creds).unwrap_err().starts_with("creating"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
