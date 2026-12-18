//! One writer per agent directory. Only report JSON goes to disk.
use super::Result;
use std::{
    env, fs,
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

const CAP: usize = 120;
pub fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
#[derive(Clone)]
pub struct Buffer(PathBuf);
impl Buffer {
    pub fn load() -> Result<Option<Self>> {
        let Some(base) = env::var_os("BUFFER_DIR") else {
            return Ok(None);
        };
        let site = env::var("SITE")?;
        let host = env::var("MONITOR_HOST")?;
        if base.is_empty() || !rustmon::valid_id(&site) || !rustmon::valid_id(&host) {
            return Err("invalid buffer settings".into());
        }
        let dir = PathBuf::from(base)
            .join(format!("site-{site}"))
            .join(format!("host-{host}"));
        fs::create_dir_all(&dir)?;
        Ok(Some(Self(dir)))
    }
    fn files(&self) -> Result<Vec<(i64, PathBuf)>> {
        let mut entries = vec![];
        for file in fs::read_dir(&self.0)? {
            let file = file?;
            if !file.file_type()?.is_file() {
                continue;
            }
            if let Some(ms) = file
                .file_name()
                .to_str()
                .and_then(|s| s.strip_suffix(".json"))
                .and_then(|s| s.parse::<i64>().ok())
            {
                entries.push((ms, file.path()));
            }
        }
        entries.sort_unstable();
        Ok(entries)
    }
    pub fn save(&self, ms: i64, data: &str) -> Result<()> {
        let tmp = self.0.join(format!("{ms}.tmp"));
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(data.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(tmp, self.0.join(format!("{ms}.json")))?;
        let files = self.files()?;
        for (_, path) in files.iter().take(files.len().saturating_sub(CAP)) {
            fs::remove_file(path)?;
            eprintln!("buffer full: evicted oldest snapshot");
        }
        Ok(())
    }
    pub fn drain(&self, mut send: impl FnMut(i64, &str) -> Result<()>) -> Result<()> {
        let cutoff = now()? - 86_390_000;
        for (ms, path) in self.files()?.into_iter().take(8) {
            if ms >= cutoff {
                if fs::metadata(&path)?.len() > 16384 {
                    let _ = fs::remove_file(&path);
                    eprintln!("buffer dropped oversized queued report");
                    continue;
                }
                let body = fs::read_to_string(&path)?;
                send(ms, &body)?;
            }
            fs::remove_file(path)?;
        }
        Ok(())
    }
}

#[test]
fn retry_survives_restart_and_is_ordered() {
    let t = now().unwrap();
    let path = env::temp_dir().join(format!("hw-{t}-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let q = Buffer(path.clone());
    q.save(t - 1, "second").unwrap();
    q.save(t - 2, "first").unwrap();
    assert!(q.drain(|_, _| Err("offline".into())).is_err());
    let mut got = vec![];
    let reopened = Buffer(path.clone());
    reopened
        .drain(|_, s| {
            got.push(s.to_string());
            Ok(())
        })
        .unwrap();
    assert_eq!(got, ["first", "second"]);
    assert!(reopened.files().unwrap().is_empty());
    fs::remove_dir(path).unwrap();
}
