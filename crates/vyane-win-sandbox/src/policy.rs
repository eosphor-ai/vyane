use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

pub(crate) const HOME_DIRS: &[(&str, &str)] = &[
    ("HOME", ""),
    ("USERPROFILE", ""),
    ("APPDATA", "AppData/Roaming"),
    ("LOCALAPPDATA", "AppData/Local"),
    ("TEMP", "AppData/Local/Temp"),
    ("TMP", "AppData/Local/Temp"),
    ("XDG_CONFIG_HOME", ".config"),
    ("XDG_DATA_HOME", ".local/share"),
    ("XDG_STATE_HOME", ".local/state"),
    ("XDG_CACHE_HOME", ".cache"),
];

pub(crate) fn environment(
    root: &Path,
    lookup: impl Fn(&str) -> Option<String>,
) -> io::Result<BTreeMap<String, String>> {
    let mut env = BTreeMap::new();
    for name in [
        "SystemRoot",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS",
        "OS",
    ] {
        if let Some(value) = lookup(name) {
            env.insert(name.to_owned(), value);
        }
    }
    let system = env
        .get("SystemRoot")
        .ok_or_else(|| io::Error::other("missing SystemRoot"))?;
    let path = format!("{};{system}\\System32", root.join("bin").display());
    if path.matches(';').count() != 1 || root.to_str().is_none() {
        return Err(io::Error::other("invalid search path"));
    }
    env.insert("PATH".into(), path);
    for &(name, sub) in HOME_DIRS {
        let mut dir = root.join("home");
        if !sub.is_empty() {
            dir.extend(sub.split('/'));
        }
        env.insert(name.into(), dir.display().to_string());
    }
    for name in [
        "AGY_CLI_DISABLE_AUTO_UPDATE",
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
    ] {
        env.insert(name.into(), "1".into());
    }
    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "GRPC_PROXY",
        "NO_PROXY",
    ] {
        let value = if name == "NO_PROXY" { "*" } else { "" };
        env.insert(name.into(), value.into());
        env.insert(name.to_ascii_lowercase(), value.into());
    }
    Ok(env)
}

const IGNORE: &[u8] = b"home/\nwork/\n";

/// Build the child argument list for a sandboxed `agy` run by preserving caller
/// arguments and appending `--add-dir <snapshot_dir>`.
pub(crate) fn launch_args(spec_args: &[OsString], snapshot_dir: &Path) -> Vec<OsString> {
    let mut args = Vec::with_capacity(spec_args.len() + 2);
    args.extend_from_slice(spec_args);
    args.push(OsString::from(crate::SNAPSHOT_DIR_ARG));
    args.push(snapshot_dir.as_os_str().to_os_string());
    args
}

/// Returns `true` when `name` matches an exact known `agy` file-backed OAuth
/// store filename (case-insensitive). Auxiliary session or scope files such as
/// `antigravity-oauth-token-unified-session` and `credential-user-scope` are
/// intentionally excluded.
pub(crate) fn is_known_login_store_filename(name: &str) -> bool {
    name.eq_ignore_ascii_case("antigravity-oauth-token")
        || name.eq_ignore_ascii_case("antigravity-oauth-token-unified")
        || name.eq_ignore_ascii_case("authstore.enc")
}

pub(crate) fn write_ignore(mut file: File) -> io::Result<()> {
    file.write_all(IGNORE)
}

pub(crate) fn check_ignore(file: File) -> io::Result<bool> {
    let mut data = Vec::new();
    file.take(IGNORE.len() as u64 + 1).read_to_end(&mut data)?;
    Ok(data == IGNORE)
}

pub(crate) fn hash(file: &mut File) -> io::Result<String> {
    let mut digest = Sha256::new();
    io::copy(file, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Stamp {
    format: u8,
    source_sha256: String,
    copy_sha256: String,
}
impl Stamp {
    pub(crate) fn verified(source: String, copy: String) -> io::Result<Self> {
        if source != copy {
            return Err(io::Error::other("image copy mismatch"));
        }
        Ok(Self {
            format: 2,
            source_sha256: source,
            copy_sha256: copy,
        })
    }
    pub(crate) fn matches(bytes: &[u8], source: &str, copy: &str) -> bool {
        serde_json::from_slice::<Self>(bytes).is_ok_and(|s| {
            s.format == 2 && source == copy && s.source_sha256 == source && s.copy_sha256 == copy
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_system_variables_and_redirected_paths() -> io::Result<()> {
        let root = Path::new("container");
        let env = environment(root, |key| match key {
            "SystemRoot" => Some("system".into()),
            "PATH" | "API_KEY" | "HtTp_PrOxY" | "NO_PROXY" | "HOME" => Some("host".into()),
            _ => None,
        })?;
        assert!(env.values().all(|v| !v.contains("host")));
        assert!(!env.contains_key("API_KEY"));
        for (key, _) in HOME_DIRS {
            assert!(Path::new(&env[*key]).starts_with(root.join("home")));
        }
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "GRPC_PROXY"] {
            assert_eq!(env[name], "");
            assert_eq!(env[&name.to_lowercase()], "");
        }
        assert_eq!(env["NO_PROXY"], "*");
        assert_eq!(env["no_proxy"], "*");
        assert_eq!(env["AGY_CLI_DISABLE_AUTO_UPDATE"], "1");
        assert_eq!(env["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"], "1");
        Ok(())
    }

    #[test]
    fn backup_rules_and_both_digests_are_required() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join(".kopiaignore");
        assert!(File::open(&path).is_err());
        write_ignore(File::create_new(&path)?)?;
        assert!(check_ignore(File::open(&path)?)?);
        let digest = hash(&mut File::open(&path)?)?;
        let bytes = serde_json::to_vec(&Stamp::verified(digest.clone(), digest.clone())?)?;
        assert!(Stamp::matches(&bytes, &digest, &digest));
        assert!(!Stamp::matches(&bytes, "changed", &digest));
        assert!(!Stamp::matches(&bytes, &digest, "changed"));
        assert!(!Stamp::matches(br#"{"format":1}"#, &digest, &digest));
        assert!(Stamp::verified(digest, "changed".into()).is_err());
        std::fs::write(&path, b"home/\n")?;
        assert!(!check_ignore(File::open(path)?)?);
        Ok(())
    }

    #[test]
    fn known_login_store_filenames_match_only_exact_store_files() {
        for accepted in [
            "antigravity-oauth-token",
            "ANTIGRAVITY-OAUTH-TOKEN",
            "antigravity-oauth-token-unified",
            "Antigravity-OAuth-Token-Unified",
            "ANTIGRAVITY-OAUTH-TOKEN-UNIFIED",
            "authstore.enc",
            "AUTHSTORE.ENC",
        ] {
            assert!(
                is_known_login_store_filename(accepted),
                "expected login store filename {accepted:?} to match"
            );
        }

        for rejected in [
            "antigravity-oauth-token-unified-session",
            "ANTIGRAVITY-OAUTH-TOKEN-UNIFIED-SESSION",
            "credential-user-scope",
            "CREDENTIAL-USER-SCOPE",
            "antigravity-oauth-token-unified.bak",
            "antigravity-oauth-token-unified.tmp",
            "antigravity-oauth-token-extra",
            "authstore.enc.bak",
            "",
            "notes.txt",
        ] {
            assert!(
                !is_known_login_store_filename(rejected),
                "expected auxiliary or unrelated filename {rejected:?} to be rejected"
            );
        }
    }

    #[test]
    fn launch_args_appends_add_dir_snapshot_and_never_workspace() {
        assert_eq!(crate::SNAPSHOT_DIR_ARG, "--add-dir");

        let snapshot_dir = Path::new("sandbox/work/0193c5a0-1234-7000-8000-000000000001");
        let base = [
            OsString::from("-p="),
            OsString::from("--input-format"),
            OsString::from("stream-json"),
            OsString::from("--output-format"),
            OsString::from("stream-json"),
            OsString::from("--model"),
            OsString::from("example-model"),
        ];

        let args = launch_args(&base, snapshot_dir);
        assert_eq!(
            args,
            vec![
                OsString::from("-p="),
                OsString::from("--input-format"),
                OsString::from("stream-json"),
                OsString::from("--output-format"),
                OsString::from("stream-json"),
                OsString::from("--model"),
                OsString::from("example-model"),
                OsString::from("--add-dir"),
                snapshot_dir.as_os_str().to_os_string(),
            ]
        );
        assert!(!args.iter().any(|arg| arg == "--workspace"));
        assert_eq!(args.iter().filter(|arg| *arg == "--add-dir").count(), 1);

        let empty_base = launch_args(&[], snapshot_dir);
        assert_eq!(
            empty_base,
            vec![
                OsString::from("--add-dir"),
                snapshot_dir.as_os_str().to_os_string(),
            ]
        );
    }
}
