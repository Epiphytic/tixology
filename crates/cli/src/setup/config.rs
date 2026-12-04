use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use crate::{failure, input_error};

use super::Result;

pub(crate) struct Config {
    lines: Vec<String>,
    settings: BTreeMap<String, (usize, String)>,
}

impl Config {
    pub(super) fn parse(contents: String) -> Result<Self> {
        let mut settings = BTreeMap::new();
        let lines: Vec<_> = contents.split_inclusive('\n').map(str::to_owned).collect();
        for (index, line) in lines.iter().enumerate() {
            let line = line.trim_end_matches(['\n', '\r']);
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let (name, mut value) = line
                .split_once('=')
                .ok_or_else(|| input_error("expected literal KEY=VALUE assignments in .env"))?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
                || name.as_bytes()[0].is_ascii_digit()
                || value.contains('\0')
            {
                return Err(input_error("invalid .env assignment"));
            }
            if let Some(delimiter) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                value = value
                    .get(1..)
                    .and_then(|rest| rest.strip_suffix(delimiter))
                    .ok_or_else(|| input_error(format!("unclosed quote for {name} in .env")))?;
            }
            if settings
                .insert(name.to_owned(), (index, value.to_owned()))
                .is_some()
            {
                return Err(input_error(format!("duplicate setting {name} in .env")));
            }
        }
        Ok(Self { lines, settings })
    }

    pub(crate) fn open(path: &Path) -> Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() => {
                Self::parse(fs::read_to_string(path).map_err(failure)?)
            }
            Ok(_) => Err(input_error("use a regular .env file in the checkout")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Self::parse(String::new()),
            Err(error) => Err(failure(error)),
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.settings
            .get(name)
            .map(|(_, value)| value.as_str())
            .filter(|value| !value.is_empty())
    }

    pub(crate) fn set(&mut self, name: &str, value: &str) -> Result<()> {
        if value.contains(['\r', '\n', '\0']) || value.starts_with(['\'', '"']) {
            return Err(input_error(format!("invalid characters in {name}")));
        }
        let line = format!("{name}={value}\n");
        let index = if let Some((index, _)) = self.settings.get(name) {
            self.lines[*index] = line;
            *index
        } else {
            if let Some(last) = self.lines.last_mut().filter(|last| !last.ends_with('\n')) {
                last.push('\n');
            }
            self.lines.push(line);
            self.lines.len() - 1
        };
        self.settings
            .insert(name.to_owned(), (index, value.to_owned()));
        Ok(())
    }

    pub(crate) fn remove(&mut self, name: &str) {
        if let Some((index, _)) = self.settings.remove(name) {
            self.lines[index].clear();
        }
    }

    pub(super) fn used_elsewhere(&self, name: &str, suffix: &str, value: &str) -> bool {
        self.settings.iter().any(|(other, (_, selected))| {
            other.ends_with(suffix) && name != other && selected == value
        })
    }

    pub(crate) fn save(&self, path: &Path) -> Result<()> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| failure("could not create temporary dotenv filename"))?;
        let staged = path.with_file_name(format!(".env.stage-{}", hex::encode(nonce)));
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&staged).map_err(failure)?;
        let result = (|| {
            for line in &self.lines {
                file.write_all(line.as_bytes())?;
            }
            file.sync_all()?;
            drop(file);
            fs::rename(&staged, path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&staged);
        }
        result.map_err(failure)
    }
}

pub(super) fn checkout() -> Result<PathBuf> {
    checkout_from(env::current_dir().map_err(failure)?)
}

pub(super) fn checkout_from(start: PathBuf) -> Result<PathBuf> {
    start
        .ancestors()
        .find(|dir| dir.join("deploy/cloudflare/deploy.sh").is_file())
        .map(Path::to_path_buf)
        .ok_or_else(|| input_error("run this command from a Tixology checkout"))
}

pub(crate) fn lock(path: &Path) -> Result<fs::File> {
    let file = open_lock(path)?;
    file.try_lock()
        .map_err(|error| failure(format!("could not lock configuration for update: {error}")))?;
    Ok(file)
}

pub(crate) fn open_lock(path: &Path) -> Result<fs::File> {
    let mut name = path
        .file_name()
        .expect("configuration path has a filename")
        .to_os_string();
    name.push(".lock");
    let path = path.with_file_name(name);
    if fs::symlink_metadata(&path).is_ok_and(|metadata| !metadata.is_file()) {
        return Err(input_error("use a regular configuration lock file"));
    }
    let mut options = fs::OpenOptions::new();
    options.create(true).write(true).read(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(failure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_preserves_unrelated_assignments_and_never_expands_them() {
        let contents = "# keep me\nDEV_HOSTNAME='dev.example.com'\nDEV_ZONE_ID=''\nUNRELATED='$(touch file)'\n";
        let mut config = Config::parse(contents.to_string()).unwrap();
        assert_eq!(config.get("UNRELATED"), Some("$(touch file)"));
        config.set("DEV_ZONE_ID", "example").unwrap();
        config.set("PARTNER_HOSTNAME", "example.org").unwrap();
        assert_eq!(
            config.lines.concat(),
            "# keep me\nDEV_HOSTNAME='dev.example.com'\nDEV_ZONE_ID=example\nUNRELATED='$(touch file)'\nPARTNER_HOSTNAME=example.org\n"
        );
        assert!(Config::parse("DEV_HOSTNAME=one\nDEV_HOSTNAME=two\n".to_owned()).is_err());
        assert!(Config::parse("touch file\n".to_owned()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn saving_configuration_atomically_replaces_it_with_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory =
            env::temp_dir().join(format!("tixology-config-atomic-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join(".env");
        fs::write(&path, "CUSTOM=present\n").unwrap();
        let previous = fs::File::open(&path).unwrap();
        let mut configuration = Config::open(&path).unwrap();
        configuration
            .set("PARTNER_HOSTNAME", "partner.example.org")
            .unwrap();
        configuration.save(&path).unwrap();
        let mut previous_text = String::new();
        std::io::Read::read_to_string(&mut &previous, &mut previous_text).unwrap();
        assert_eq!(previous_text, "CUSTOM=present\n");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "CUSTOM=present\nPARTNER_HOSTNAME=partner.example.org\n"
        );
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_dir_all(&directory).unwrap();
    }
}
