//! `tacive update`: self-update the `tacive` CLI binary from GitHub Releases
//! with HTTPS enforcement, SHA-256 checksum verification, and atomic binary replacement.

use std::cmp::Ordering;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::Args;
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::term::TermStyle;

const DEFAULT_REPO: &str = "tacive/tacive";
const MAX_RELEASE_JSON_BYTES: usize = 1024 * 1024;
const MAX_SUMS_BYTES: usize = 256 * 1024;
const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;

const UPDATE_AFTER_LONG_HELP: &str = "\
Examples:
  tacive update --check             Check if a newer release is available
  tacive update                     Download, verify SHA-256, and install the latest release
  tacive update --version v0.1.0    Install a specific release tag
  tacive update --force             Reinstall even if already on the target version";

#[derive(Args, Debug, Clone)]
#[command(after_long_help = UPDATE_AFTER_LONG_HELP)]
pub struct UpdateArgs {
    /// Check if a newer release is available without modifying the binary.
    #[arg(long)]
    pub check: bool,

    /// Install a specific release tag (e.g. `v0.1.0`). Defaults to the latest GitHub Release.
    #[arg(long)]
    pub version: Option<String>,

    /// Reinstall even if the running binary already matches the target version.
    #[arg(short, long)]
    pub force: bool,

    /// Output status or update summary as JSON.
    #[arg(long)]
    pub json: bool,

    /// Override GitHub repository (`owner/repo`).
    #[arg(long, default_value = DEFAULT_REPO, hide = true)]
    pub repo: String,
}

#[cfg(feature = "tui")]
impl UpdateArgs {
    pub fn default_for_cli() -> Self {
        Self {
            check: false,
            version: None,
            force: false,
            json: false,
            repo: DEFAULT_REPO.to_owned(),
        }
    }
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> anyhow::Result<Self> {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path)
            .with_context(|| format!("failed to create temporary directory {}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub async fn run_update(args: UpdateArgs) -> anyhow::Result<()> {
    validate_repo(&args.repo)?;
    let target = current_release_target()?;
    let current_ver = env!("CARGO_PKG_VERSION");

    let client = build_https_client()?;
    let target_tag = match args.version.as_deref() {
        Some(raw) => normalize_and_validate_tag(raw)?,
        None => fetch_latest_tag(&client, &args.repo).await?,
    };
    let target_ver = target_tag.strip_prefix('v').unwrap_or(&target_tag);
    let update_available = is_newer_version(current_ver, target_ver)?;

    if args.check {
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "current": current_ver,
                    "latest": target_ver,
                    "tag": target_tag,
                    "target": target,
                    "updateAvailable": update_available,
                }))?
            );
        } else {
            let s = TermStyle::for_stdout();
            println!();
            if update_available {
                println!("{}", s.header("tacive update", &s.cyan("update available")));
            } else {
                println!("{}", s.header("tacive update", &s.status_on("up to date")));
            }
            println!();
            println!("{}", s.kv("Current", &format!("v{current_ver}")));
            println!("{}", s.kv("Target", &target_tag));
            println!("{}", s.kv("Platform", target));
            if update_available {
                println!();
                println!("  {} Run {} to upgrade", s.arrow(), s.cyan("tacive update"));
            }
            println!();
        }
        return Ok(());
    }

    if !args.force
        && ((args.version.is_none() && !update_available)
            || (args.version.is_some() && current_ver == target_ver))
    {
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "updated": false,
                    "current": current_ver,
                    "latest": target_ver,
                    "tag": target_tag,
                    "target": target,
                }))?
            );
        } else {
            let s = TermStyle::for_stdout();
            println!();
            println!(
                "  {} tacive {} is already up to date",
                s.ok(),
                s.bold(&format!("v{current_ver}"))
            );
            println!();
        }
        return Ok(());
    }

    let archive_name = format!("tacive-{target_tag}-{target}.tar.gz");
    let base_url = format!(
        "https://github.com/{}/releases/download/{target_tag}",
        args.repo
    );
    let sums_url = format!("{base_url}/SHA256SUMS.txt");
    let archive_url = format!("{base_url}/{archive_name}");

    if !args.json {
        let s = TermStyle::for_stderr();
        eprintln!(
            "  {} Downloading {} ({target})...",
            s.arrow(),
            s.bold(&target_tag)
        );
    }

    let sums_bytes = download_https_bytes(&client, &sums_url, MAX_SUMS_BYTES)
        .await
        .with_context(|| format!("failed to download checksums from {sums_url}"))?;
    let sums_text = String::from_utf8(sums_bytes).context("SHA256SUMS.txt was not valid UTF-8")?;
    let expected_sha = parse_sha256sums(&sums_text, &archive_name)?;

    let archive_bytes = download_https_bytes(&client, &archive_url, MAX_ARCHIVE_BYTES)
        .await
        .with_context(|| format!("failed to download release archive from {archive_url}"))?;
    verify_sha256_bytes(&archive_bytes, &expected_sha)?;

    let tmp_dir = TempDirGuard::create("tacive-update")?;
    let archive_path = tmp_dir.path().join(&archive_name);
    fs::write(&archive_path, &archive_bytes)
        .with_context(|| format!("failed to write {}", archive_path.display()))?;

    let extract_dir = tmp_dir.path().join("extract");
    fs::create_dir_all(&extract_dir)
        .with_context(|| format!("failed to create {}", extract_dir.display()))?;

    extract_binary_from_tar_gz(&archive_path, &extract_dir)?;
    let extracted_bin = extract_dir.join("tacive");
    let meta = fs::symlink_metadata(&extracted_bin).with_context(|| {
        format!("extracted archive {archive_name} did not contain `tacive` binary")
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("extracted `tacive` entry is not a regular file");
    }

    let dest_exe = std::env::current_exe()
        .context("failed to locate the currently running `tacive` executable")?;
    atomic_replace_binary(&extracted_bin, &dest_exe)?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "updated": true,
                "previous": current_ver,
                "current": target_ver,
                "tag": target_tag,
                "target": target,
                "path": dest_exe.display().to_string(),
            }))?
        );
    } else {
        let s = TermStyle::for_stdout();
        println!();
        println!("{}", s.header("tacive update", &s.status_on("updated")));
        println!();
        println!("{}", s.kv("Previous", &format!("v{current_ver}")));
        println!("{}", s.kv("Current", &target_tag));
        println!("{}", s.kv("Binary", &dest_exe.display().to_string()));
        println!();
    }

    Ok(())
}

fn build_https_client() -> anyhow::Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(format!("tacive/{}", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .context("failed to construct HTTPS client")
}

async fn fetch_latest_tag(client: &reqwest::Client, repo: &str) -> anyhow::Result<String> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let bytes = download_https_bytes(client, &url, MAX_RELEASE_JSON_BYTES)
        .await
        .with_context(|| format!("failed to query latest release from {url}"))?;
    let release: GitHubRelease =
        serde_json::from_slice(&bytes).context("failed to parse GitHub Releases JSON response")?;
    normalize_and_validate_tag(&release.tag_name)
}

async fn download_https_bytes(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> anyhow::Result<Vec<u8>> {
    if !url.starts_with("https://") {
        bail!("refusing non-HTTPS URL: {url}");
    }

    let mut resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await?;

    if resp.url().scheme() != "https" {
        bail!("refusing non-HTTPS redirect target: {}", resp.url());
    }

    let status = resp.status();
    if !status.is_success() {
        bail!("HTTP {status} from {url}");
    }

    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        bail!("response exceeded maximum allowed size ({max_bytes} bytes)");
    }

    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            bail!("response exceeded maximum allowed size ({max_bytes} bytes)");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn extract_binary_from_tar_gz(archive_path: &Path, extract_dir: &Path) -> anyhow::Result<()> {
    let status = Command::new("tar")
        .arg("-xzf")
        .arg(archive_path)
        .arg("-C")
        .arg(extract_dir)
        .arg("tacive")
        .status()
        .context("failed to invoke `tar` to extract release archive")?;
    if !status.success() {
        bail!("`tar` exited with status {status}");
    }
    Ok(())
}

pub fn atomic_replace_binary(new_bin: &Path, dest: &Path) -> anyhow::Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("executable path {} has no parent directory", dest.display())
        })?;

    let sibling_tmp = parent.join(format!(".tacive-update-{}.tmp", Uuid::new_v4()));

    let mut file = match create_executable_temp(&sibling_tmp) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            bail!(
                "permission denied updating {} — if installed via Homebrew or a system package manager, upgrade with that tool or `cargo install tacive --force`, or re-run with write permissions",
                dest.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to stage updated binary at {}",
                    sibling_tmp.display()
                )
            });
        }
    };

    let write_res: anyhow::Result<()> = (|| {
        let mut src = fs::File::open(new_bin)
            .with_context(|| format!("failed to open {}", new_bin.display()))?;
        std::io::copy(&mut src, &mut file)
            .with_context(|| format!("failed to copy binary to {}", sibling_tmp.display()))?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();

    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&sibling_tmp);
        return Err(err);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&sibling_tmp, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&sibling_tmp);
            return Err(err)
                .with_context(|| format!("failed to chmod 0755 {}", sibling_tmp.display()));
        }
    }

    if let Err(err) = fs::rename(&sibling_tmp, dest) {
        let _ = fs::remove_file(&sibling_tmp);
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            bail!(
                "permission denied replacing {} — if installed via Homebrew or a system package manager, upgrade with that tool or `cargo install tacive --force`",
                dest.display()
            );
        }
        return Err(err).with_context(|| format!("failed to replace {}", dest.display()));
    }

    Ok(())
}

fn create_executable_temp(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o755);
    }
    opts.open(path)
}

pub fn current_release_target() -> anyhow::Result<&'static str> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Ok("aarch64-apple-darwin")
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        Ok("x86_64-apple-darwin")
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Ok("x86_64-unknown-linux-musl")
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        Ok("aarch64-unknown-linux-musl")
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
    )))]
    {
        bail!(
            "prebuilt self-update is not available for {}/{}; upgrade with `cargo install tacive --force`",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    }
}

pub fn validate_repo(repo: &str) -> anyhow::Result<()> {
    let Some((owner, name)) = repo.split_once('/') else {
        bail!("invalid repository `{repo}`: expected `owner/repo`");
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if !valid_part(owner) || !valid_part(name) || name.contains('/') {
        bail!("invalid repository `{repo}`: expected `owner/repo`");
    }
    Ok(())
}

pub fn normalize_and_validate_tag(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("release version tag cannot be empty");
    }
    let tag = if trimmed.starts_with('v') {
        trimmed.to_owned()
    } else {
        format!("v{trimmed}")
    };
    let rest = &tag[1..];
    if rest.is_empty()
        || rest.contains("..")
        || !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("invalid release tag `{raw}`");
    }
    Ok(tag)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSemver {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

pub fn parse_semver(raw: &str) -> anyhow::Result<ParsedSemver> {
    let stripped = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let without_build = stripped.split('+').next().unwrap_or(stripped);
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) if !p.is_empty() => (c, Some(p.to_owned())),
        Some(_) => bail!("invalid semver `{raw}`: empty prerelease"),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("invalid semver `{raw}`"))?
        .parse::<u64>()
        .with_context(|| format!("invalid major version in `{raw}`"))?;
    let minor = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("invalid semver `{raw}`"))?
        .parse::<u64>()
        .with_context(|| format!("invalid minor version in `{raw}`"))?;
    let patch = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("invalid semver `{raw}`"))?
        .parse::<u64>()
        .with_context(|| format!("invalid patch version in `{raw}`"))?;
    if parts.next().is_some() {
        bail!("invalid semver `{raw}`: too many components");
    }
    Ok(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

pub fn is_newer_version(current: &str, candidate: &str) -> anyhow::Result<bool> {
    let cur = parse_semver(current)?;
    let cand = parse_semver(candidate)?;
    Ok(compare_semver(&cand, &cur) == Ordering::Greater)
}

fn compare_semver(a: &ParsedSemver, b: &ParsedSemver) -> Ordering {
    (a.major, a.minor, a.patch)
        .cmp(&(b.major, b.minor, b.patch))
        .then_with(|| match (&a.pre, &b.pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(pa), Some(pb)) => compare_prerelease(pa, pb),
        })
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(sa), Some(sb)) => {
                let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => sa.cmp(sb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

pub fn parse_sha256sums(sums: &str, filename: &str) -> anyhow::Result<String> {
    for line in sums.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((hash_part, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let entry_name = rest.trim().trim_start_matches('*').trim_start_matches("./");
        if entry_name == filename {
            let hash_lower = hash_part.to_ascii_lowercase();
            if hash_lower.len() != 64 || !hash_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("malformed SHA-256 digest for `{filename}` in SHA256SUMS.txt");
            }
            return Ok(hash_lower);
        }
    }
    bail!("checksum for `{filename}` was not found in SHA256SUMS.txt")
}

pub fn verify_sha256_bytes(bytes: &[u8], expected_hex: &str) -> anyhow::Result<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid expected SHA-256 hex digest");
    }
    let actual_digest = digest(&SHA256, bytes);
    let mut actual_hex = String::with_capacity(64);
    for byte in actual_digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut actual_hex, "{byte:02x}");
    }
    if actual_hex != expected {
        bail!("SHA-256 checksum mismatch (expected {expected}, got {actual_hex})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_repo_and_tags() {
        assert!(validate_repo("tacive/tacive").is_ok());
        assert!(validate_repo("my-org/tacive.cli_2").is_ok());
        assert!(validate_repo("tacive").is_err());
        assert!(validate_repo("tacive/a/b").is_err());
        assert!(validate_repo("../evil").is_err());

        assert_eq!(normalize_and_validate_tag("0.1.0").unwrap(), "v0.1.0");
        assert_eq!(
            normalize_and_validate_tag(" v0.2.1-rc.1 ").unwrap(),
            "v0.2.1-rc.1"
        );
        assert!(normalize_and_validate_tag("").is_err());
        assert!(normalize_and_validate_tag("v0.1.0/../evil").is_err());
        assert!(normalize_and_validate_tag("v0.1.0;rm").is_err());
    }

    #[test]
    fn semver_comparison_handles_stable_and_prereleases() {
        assert!(is_newer_version("0.1.0", "0.1.1").unwrap());
        assert!(is_newer_version("0.1.0", "0.2.0").unwrap());
        assert!(is_newer_version("0.1.0", "1.0.0").unwrap());
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0").unwrap());
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0-rc.2").unwrap());
        assert!(!is_newer_version("0.1.0", "0.1.0").unwrap());
        assert!(!is_newer_version("0.2.0", "0.1.9").unwrap());
        assert!(!is_newer_version("0.2.0", "0.2.0-rc.1").unwrap());
    }

    #[test]
    fn parses_sha256sums_formats_and_verifies_bytes() {
        let payload = b"tacive-release-bytes";
        let actual_digest = digest(&SHA256, payload);
        let hex: String = actual_digest
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let sums = format!(
            "0000000000000000000000000000000000000000000000000000000000000000  other.tar.gz\n\
             {}  *tacive-v0.1.0-aarch64-apple-darwin.tar.gz\n",
            hex.to_ascii_uppercase()
        );
        let parsed = parse_sha256sums(&sums, "tacive-v0.1.0-aarch64-apple-darwin.tar.gz").unwrap();
        assert_eq!(parsed, hex);
        verify_sha256_bytes(payload, &parsed).expect("matching digest passes");
        verify_sha256_bytes(b"tampered", &parsed).expect_err("tampered bytes must fail");
        parse_sha256sums(&sums, "missing.tar.gz").expect_err("missing entry must fail");
    }

    #[test]
    fn atomic_replace_binary_swaps_contents_sets_exec_mode_and_cleans_up() {
        let dir = TempDirGuard::create("tacive-update-replace-test").unwrap();
        let src_bin = dir.path().join("new-tacive");
        let dest_bin = dir.path().join("tacive");

        fs::write(&dest_bin, b"old-binary").unwrap();
        fs::write(&src_bin, b"new-binary-v2").unwrap();

        atomic_replace_binary(&src_bin, &dest_bin).expect("atomic replace succeeds");
        assert_eq!(fs::read(&dest_bin).unwrap(), b"new-binary-v2");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dest_bin).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".tacive-update-")
            })
            .collect();
        assert!(leftovers.is_empty(), "no leftover .tmp files should remain");
    }
}
