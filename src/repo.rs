// Everything that touches the repo: listing files, history, staged changes,
// rewriting secrets into 1claw:// references, the pre-commit hook.

use crate::scanner::{self, Hit, fingerprint};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const REF_PREFIX: &str = "1claw://";
const MAX_FILE: u64 = 1_500_000;
const HISTORY_COMMITS: &str = "400";
const IGNORE_FILE: &str = ".git-guard-ignore";

#[derive(Clone, Debug, PartialEq)]
pub enum Source {
    Tree,
    History { commit: String, author: String, date: String },
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub id: String,
    pub file: String,
    pub hit: Hit,
    pub source: Source,
    /// the same value also shows up in history (so moving it isn't enough)
    pub in_history: bool,
}

pub struct Scan {
    pub root: PathBuf,
    pub name: String,
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    /// env-ish files git is tracking, these should be ignored instead
    pub tracked_env: Vec<String>,
    pub is_git: bool,
}

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git").arg("-C").arg(root).args(args).output().map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn repo_root(p: &Path) -> Option<PathBuf> {
    git(p, &["rev-parse", "--show-toplevel"]).ok().map(|s| PathBuf::from(s.trim()))
}

fn skip_dir(name: &str) -> bool {
    matches!(name, ".git" | "node_modules" | "target" | "dist" | "build" | ".venv" | "venv" | "__pycache__" | ".next" | "vendor")
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if !skip_dir(&name) {
                walk(root, &p, out);
            }
        } else if let Ok(rel) = p.strip_prefix(root) {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

pub fn list_files(root: &Path, is_git: bool) -> Vec<String> {
    if is_git {
        // tracked + untracked-but-not-ignored, i.e. what could end up in a commit
        if let Ok(s) = git(root, &["ls-files", "-co", "--exclude-standard"]) {
            return s.lines().filter(|l| !l.is_empty()).map(str::to_string).collect();
        }
    }
    let mut v = vec![];
    walk(root, root, &mut v);
    v
}

fn read_text(p: &Path) -> Option<String> {
    let meta = std::fs::metadata(p).ok()?;
    if meta.len() > MAX_FILE {
        return None;
    }
    let bytes = std::fs::read(p).ok()?;
    if bytes.iter().take(8000).any(|b| *b == 0) {
        return None; // binary
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn ignored(root: &Path) -> HashSet<String> {
    std::fs::read_to_string(root.join(IGNORE_FILE))
        .map(|s| s.lines().map(|l| l.split('#').next().unwrap_or("").trim().to_string()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default()
}

pub fn add_ignore(root: &Path, f: &Finding) -> Result<(), String> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(root.join(IGNORE_FILE)).map_err(|e| e.to_string())?;
    writeln!(file, "{}  # {} in {}:{}", f.id, f.hit.rule, f.file, f.hit.line).map_err(|e| e.to_string())
}

pub fn is_env_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    (name == ".env" || name.starts_with(".env.") || name.ends_with(".env"))
        && !name.ends_with(".example")
        && !name.ends_with(".sample")
        && !name.ends_with(".template")
}

pub fn scan(path: &Path, history: bool) -> Result<Scan, String> {
    if !path.is_dir() {
        return Err(format!("{} isn't a folder", path.display()));
    }
    let root = repo_root(path).unwrap_or_else(|| path.to_path_buf());
    let is_git = root.join(".git").exists();
    let skip = ignored(&root);
    let files = list_files(&root, is_git);
    let mut findings = vec![];
    for f in &files {
        let Some(text) = read_text(&root.join(f)) else { continue };
        for hit in scanner::scan(&text) {
            let id = fingerprint(hit.rule, &hit.secret);
            if skip.contains(&id) {
                continue;
            }
            findings.push(Finding { id, file: f.clone(), hit, source: Source::Tree, in_history: false });
        }
    }
    if is_git && history {
        let tree_ids: HashSet<String> = findings.iter().map(|f| f.id.clone()).collect();
        let mut seen = HashSet::new();
        for f in scan_history(&root)? {
            if skip.contains(&f.id) || !seen.insert(f.id.clone()) {
                continue;
            }
            if tree_ids.contains(&f.id) {
                for t in findings.iter_mut().filter(|t| t.id == f.id) {
                    t.in_history = true;
                }
            } else {
                findings.push(f);
            }
        }
    }
    let tracked_env = if is_git {
        git(&root, &["ls-files"]).map(|s| s.lines().filter(|l| is_env_file(l)).map(str::to_string).collect()).unwrap_or_default()
    } else {
        vec![]
    };
    let name = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "repo".into());
    Ok(Scan { root, name, files_scanned: files.len(), findings, tracked_env, is_git })
}

/// Added lines in the last N commits, grouped per (commit, file).
fn scan_history(root: &Path) -> Result<Vec<Finding>, String> {
    let log = git(root, &["log", "-p", "--all", "-n", HISTORY_COMMITS, "--no-color", "--no-ext-diff", "-U0",
        "--format=%x00%h%x09%an%x09%ad", "--date=short"])?;
    let mut out = vec![];
    let (mut commit, mut author, mut date) = (String::new(), String::new(), String::new());
    let mut file = String::new();
    let mut added = String::new();
    let flush = |commit: &str, author: &str, date: &str, file: &str, added: &mut String, out: &mut Vec<Finding>| {
        if !added.is_empty() && !file.is_empty() {
            for hit in scanner::scan(added) {
                let id = fingerprint(hit.rule, &hit.secret);
                out.push(Finding {
                    id,
                    file: file.to_string(),
                    hit,
                    source: Source::History { commit: commit.into(), author: author.into(), date: date.into() },
                    in_history: true,
                });
            }
        }
        added.clear();
    };
    for line in log.lines() {
        if let Some(h) = line.strip_prefix('\0') {
            flush(&commit, &author, &date, &file, &mut added, &mut out);
            let mut p = h.split('\t');
            commit = p.next().unwrap_or("").into();
            author = p.next().unwrap_or("").into();
            date = p.next().unwrap_or("").into();
        } else if let Some(f) = line.strip_prefix("+++ ") {
            flush(&commit, &author, &date, &file, &mut added, &mut out);
            file = f.strip_prefix("b/").unwrap_or(f).to_string();
        } else if let Some(a) = line.strip_prefix('+') {
            added.push_str(a);
            added.push('\n');
        }
    }
    flush(&commit, &author, &date, &file, &mut added, &mut out);
    Ok(out)
}

/// Lines being added in the staged diff, for the pre-commit hook.
pub fn staged(root: &Path) -> Result<Vec<(String, Hit)>, String> {
    let diff = git(root, &["diff", "--cached", "--no-color", "--no-ext-diff", "-U0"])?;
    let skip = ignored(root);
    let mut out = vec![];
    let mut file = String::new();
    let mut added = String::new();
    let flush = |file: &str, added: &mut String, out: &mut Vec<(String, Hit)>| {
        for h in scanner::scan(added) {
            if !skip.contains(&fingerprint(h.rule, &h.secret)) {
                out.push((file.to_string(), h));
            }
        }
        added.clear();
    };
    for line in diff.lines() {
        if let Some(f) = line.strip_prefix("+++ ") {
            flush(&file, &mut added, &mut out);
            file = f.strip_prefix("b/").unwrap_or(f).to_string();
        } else if let Some(a) = line.strip_prefix('+') {
            added.push_str(a);
            added.push('\n');
        }
    }
    flush(&file, &mut added, &mut out);
    Ok(out)
}

pub fn reference(vault: &str, path: &str) -> String {
    format!("{REF_PREFIX}{vault}/{path}")
}

/// `1claw://production/stripe/key` -> (production, stripe/key)
pub fn parse_ref(s: &str) -> Option<(String, String)> {
    let rest = s.trim().trim_matches(['"', '\'']).strip_prefix(REF_PREFIX)?;
    let (v, p) = rest.split_once('/')?;
    (!v.is_empty() && !p.is_empty()).then(|| (v.to_string(), p.to_string()))
}

/// Replace the secret in the file with its reference. Returns how many spots changed.
pub fn rewrite(root: &Path, file: &str, secret: &str, reference: &str) -> Result<usize, String> {
    let p = root.join(file);
    let text = std::fs::read_to_string(&p).map_err(|e| format!("{file}: {e}"))?;
    let n = text.matches(secret).count();
    if n == 0 {
        return Err(format!("{file}: value not found anymore (already changed?)"));
    }
    std::fs::write(&p, text.replace(secret, reference)).map_err(|e| format!("{file}: {e}"))?;
    Ok(n)
}

/// Stop tracking a file and add it to .gitignore.
pub fn untrack(root: &Path, file: &str) -> Result<(), String> {
    git(root, &["rm", "--cached", "--quiet", "--", file])?;
    let gi = root.join(".gitignore");
    let cur = std::fs::read_to_string(&gi).unwrap_or_default();
    if !cur.lines().any(|l| l.trim() == file || l.trim() == format!("/{file}")) {
        let sep = if cur.is_empty() || cur.ends_with('\n') { "" } else { "\n" };
        std::fs::write(&gi, format!("{cur}{sep}# secrets live in 1Claw now (git-guard)\n/{file}\n")).map_err(|e| e.to_string())?;
    }
    Ok(())
}

// --- pre-commit hook ---

const MARK: &str = "# installed by git-guard";

fn hooks_dir(root: &Path) -> Result<PathBuf, String> {
    let s = git(root, &["rev-parse", "--git-path", "hooks"])?;
    let p = PathBuf::from(s.trim());
    Ok(if p.is_absolute() { p } else { root.join(p) })
}

pub fn hook_installed(root: &Path) -> bool {
    hooks_dir(root).ok().and_then(|d| std::fs::read_to_string(d.join("pre-commit")).ok()).is_some_and(|s| s.contains(MARK))
}

pub fn hook_script(exe: &Path) -> String {
    let exe = exe.to_string_lossy().replace('\\', "/");
    format!(
        "#!/bin/sh\n{MARK}. blocks commits that add secrets.\n# skip once with: git commit --no-verify\n\"{exe}\" hook || exit 1\nhere=\"$(dirname \"$0\")\"\nif [ -x \"$here/pre-commit.local\" ]; then exec \"$here/pre-commit.local\" \"$@\"; fi\nexit 0\n"
    )
}

pub fn install_hook(root: &Path) -> Result<PathBuf, String> {
    let dir = hooks_dir(root)?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let hook = dir.join("pre-commit");
    // keep whatever hook was there, we chain to it
    if let Ok(old) = std::fs::read_to_string(&hook) {
        if !old.contains(MARK) {
            std::fs::rename(&hook, dir.join("pre-commit.local")).map_err(|e| e.to_string())?;
        }
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    std::fs::write(&hook, hook_script(&exe)).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    Ok(hook)
}

pub fn remove_hook(root: &Path) -> Result<(), String> {
    let dir = hooks_dir(root)?;
    let hook = dir.join("pre-commit");
    if std::fs::read_to_string(&hook).is_ok_and(|s| s.contains(MARK)) {
        std::fs::remove_file(&hook).map_err(|e| e.to_string())?;
        let local = dir.join("pre-commit.local");
        if local.exists() {
            std::fs::rename(local, hook).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_repo() -> PathBuf {
        let d = std::env::temp_dir().join(format!("gg-test-{}-{}", std::process::id(), crate::scanner::fingerprint("t", &format!("{:?}", std::time::Instant::now()))));
        std::fs::create_dir_all(&d).unwrap();
        let run = |a: &[&str]| assert!(Command::new("git").arg("-C").arg(&d).args(a).output().unwrap().status.success(), "{a:?}");
        run(&["init", "-q"]);
        run(&["config", "user.email", "t@t"]);
        run(&["config", "user.name", "t"]);
        d
    }

    #[test]
    fn refs() {
        assert_eq!(parse_ref("1claw://production/stripe/key"), Some(("production".into(), "stripe/key".into())));
        assert_eq!(parse_ref("\"1claw://p/x\""), Some(("p".into(), "x".into())));
        assert_eq!(parse_ref("sk_live_x"), None);
    }

    #[test]
    fn env_files() {
        assert!(is_env_file(".env"));
        assert!(is_env_file("api/.env.production"));
        assert!(!is_env_file(".env.example"));
        assert!(!is_env_file("src/env.rs"));
    }

    #[test]
    fn scan_history_rewrite_and_hook() {
        let d = tmp_repo();
        let key = "sk_live_51Hx9QmDEMOkey7781abc";
        std::fs::write(d.join(".env"), format!("STRIPE_KEY={key}\nPORT=8080\n")).unwrap();
        std::fs::write(d.join("old.py"), "TOKEN = 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789'\n").unwrap();
        let g = |a: &[&str]| Command::new("git").arg("-C").arg(&d).args(a).output().unwrap();
        g(&["add", "."]);
        g(&["commit", "-qm", "oops"]);
        std::fs::write(d.join("old.py"), "TOKEN = os.environ['TOKEN']\n").unwrap();
        g(&["commit", "-qam", "fix"]);

        let s = scan(&d, true).unwrap();
        let tree: Vec<_> = s.findings.iter().filter(|f| f.source == Source::Tree).collect();
        assert_eq!(tree.len(), 1);
        assert!(tree[0].in_history);
        assert!(s.findings.iter().any(|f| matches!(f.source, Source::History { .. }) && f.hit.rule == "GitHub token"));
        assert_eq!(s.tracked_env, vec![".env".to_string()]);

        assert_eq!(rewrite(&d, ".env", key, "1claw://production/shop/stripe_key").unwrap(), 1);
        assert!(std::fs::read_to_string(d.join(".env")).unwrap().contains("STRIPE_KEY=1claw://production/shop/stripe_key"));
        assert!(scan(&d, false).unwrap().findings.is_empty());

        // staged secret gets caught
        std::fs::write(d.join("new.txt"), format!("x={key}\n")).unwrap();
        g(&["add", "new.txt"]);
        assert_eq!(staged(&d).unwrap().len(), 1);

        untrack(&d, ".env").unwrap();
        assert!(std::fs::read_to_string(d.join(".gitignore")).unwrap().contains("/.env"));
        install_hook(&d).unwrap();
        assert!(hook_installed(&d));
        remove_hook(&d).unwrap();
        assert!(!hook_installed(&d));
        let _ = std::fs::remove_dir_all(&d);
    }
}
