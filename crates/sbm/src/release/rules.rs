use super::{REGULAR_ARCHIVE_MODE, write_file_with_mode};
use crate::http_client::ReleaseHttpClient;
use sbm_config::default_rule_sets;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_RULE_SET_BYTES: usize = 32 * 1024 * 1024;
/// Download and validate all 7 bundled binary `.srs` rule sets into `rules_dir`.
pub(super) async fn prepare_rule_sets(
    http: &ReleaseHttpClient,
    github_api_base: &str,
    raw_github_base: &str,
    github_token: Option<&str>,
    sing_box: &Path,
    rules_dir: &Path,
) -> Result<Vec<PathBuf>, String> {
    fs::create_dir_all(rules_dir)
        .map_err(|err| format!("create rules dir {}: {err}", rules_dir.display()))?;

    let specs = default_rule_sets();
    let mut parsed_sources = Vec::with_capacity(specs.len());
    for spec in &specs {
        let (repo, revision, rel_path) = parse_raw_github_source(&spec.url)?;
        let leaf = Path::new(&spec.path)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid rule-set path: {:?}", spec.path))?
            .to_string();
        parsed_sources.push((leaf, repo, revision, rel_path));
    }

    // Resolve each unique (repo, revision) to an immutable 40-hex commit SHA once via GitHub API.
    let mut commit_shas: BTreeMap<(String, String), String> = BTreeMap::new();
    for (_, repo, revision, _) in &parsed_sources {
        let key = (repo.clone(), revision.clone());
        if commit_shas.contains_key(&key) {
            continue;
        }
        let sha =
            super::github::resolve_commit(http, github_api_base, github_token, repo, revision)
                .await?;
        commit_shas.insert(key, sha);
    }

    // Download each `.srs` from raw.githubusercontent.com WITHOUT Authorization header and verify via `sing-box check`.
    let mut out_paths = Vec::with_capacity(parsed_sources.len());
    for (leaf, repo, revision, rel_path) in parsed_sources {
        let commit = commit_shas
            .get(&(repo.clone(), revision.clone()))
            .expect("resolved above");
        let url = format!(
            "{}/{repo}/{commit}/{rel_path}",
            raw_github_base.trim_end_matches('/')
        );
        // Never send Authorization header to raw.githubusercontent.com.
        let resp = http.get_bytes(&url, None, None, MAX_RULE_SET_BYTES).await?;
        if !(200..300).contains(&resp.status) {
            return Err(format!(
                "download rule-set {leaf} from {repo}@{commit} failed with HTTP {}",
                resp.status
            ));
        }
        let dest = rules_dir.join(&leaf);
        write_file_with_mode(&dest, &resp.body, REGULAR_ARCHIVE_MODE)?;
        validate_srs_file(sing_box, &dest)?;
        out_paths.push(dest);
    }

    Ok(out_paths)
}

/// Validate a raw GitHub rule-set URL strictly matching `https://raw.githubusercontent.com/<owner>/<repo>/<rev>/<path>`.
pub fn parse_raw_github_source(url: &str) -> Result<(String, String, String), String> {
    let rest = url
        .strip_prefix("https://raw.githubusercontent.com/")
        .ok_or_else(|| {
            format!("unsupported rule-set URL (must use raw.githubusercontent.com): {url}")
        })?;
    if rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "rule-set URL must not include query or fragment: {url}"
        ));
    }
    let parts: Vec<&str> = rest.splitn(4, '/').collect();
    if parts.len() != 4 {
        return Err(format!("malformed raw.githubusercontent.com path: {url}"));
    }
    let (owner, repo, rev, file_path) = (parts[0], parts[1], parts[2], parts[3]);
    let valid_token = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    if !valid_token(owner) || !valid_token(repo) || !valid_token(rev) {
        return Err(format!(
            "invalid owner/repo/revision in rule-set URL: {url}"
        ));
    }
    if file_path.is_empty()
        || file_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!("invalid file path in rule-set URL: {url}"));
    }
    Ok((
        format!("{owner}/{repo}"),
        rev.to_string(),
        file_path.to_string(),
    ))
}

fn validate_srs_file(sing_box: &Path, srs_path: &Path) -> Result<(), String> {
    let abs = fs::canonicalize(srs_path).unwrap_or_else(|_| srs_path.to_path_buf());
    let check_path = srs_path.with_extension("srs.check.json");
    let check_cfg = serde_json::json!({
        "route": {
            "rule_set": [{
                "type": "local",
                "tag": "check",
                "format": "binary",
                "path": abs.to_string_lossy(),
            }]
        }
    });
    let bytes = serde_json::to_vec(&check_cfg).map_err(|e| e.to_string())?;
    write_file_with_mode(&check_path, &bytes, REGULAR_ARCHIVE_MODE)?;
    let status = Command::new(sing_box)
        .args(["check", "-c"])
        .arg(&check_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| format!("run sing-box rule-set check: {err}"));
    let _ = fs::remove_file(&check_path);
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!(
            "downloaded rule-set {} failed sing-box check (exit {s})",
            srs_path.display()
        )),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_github_source_validator_rejects_traversal_and_non_raw_hosts() {
        assert_eq!(
            parse_raw_github_source(
                "https://raw.githubusercontent.com/Dreista/sing-box-rule-set-cn/rule-set/gfwlist.txt.srs"
            )
            .unwrap(),
            (
                "Dreista/sing-box-rule-set-cn".to_string(),
                "rule-set".to_string(),
                "gfwlist.txt.srs".to_string()
            )
        );
        assert!(parse_raw_github_source("https://example.com/a/b/c/d.srs").is_err());
        assert!(
            parse_raw_github_source(
                "https://raw.githubusercontent.com/Dreista/repo/main/../etc/passwd"
            )
            .is_err()
        );
        assert!(
            parse_raw_github_source(
                "https://raw.githubusercontent.com/Dreista/repo/main/a.srs?token=1"
            )
            .is_err()
        );
    }
}
