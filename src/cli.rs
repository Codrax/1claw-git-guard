// Headless commands. No args = the GUI.
//
//   git-guard scan [path] [--history]     list findings, exit 1 if any
//   git-guard hook                        pre-commit: block staged secrets
//   git-guard install-hook [path]         / remove-hook [path]
//   git-guard run [--env-file F] -- cmd   resolve 1claw:// refs, then run cmd
//   git-guard get 1claw://vault/path      print one value

use crate::api::{Client, Credentials, KeyKind};
use crate::config::Settings;
use crate::repo::{self, Source, parse_ref};
use crate::scanner::mask;
use std::collections::HashMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

const HELP: &str = "git-guard: find leaked secrets and move them into 1Claw

usage:
  git-guard                              open the app
  git-guard scan [path] [--history]      list secrets (exit 1 if any)
  git-guard hook                         pre-commit check on staged changes
  git-guard install-hook [path]          install the pre-commit hook
  git-guard remove-hook [path]
  git-guard run [--env-file F] -- CMD    run CMD with 1claw:// refs resolved
  git-guard get 1claw://vault/path       print a secret

run/get use ONECLAW_API_KEY, or the key saved with 'remember me' in the app.";

fn red(s: &str) -> String {
    if std::io::stderr().is_terminal() { format!("\x1b[31m{s}\x1b[0m") } else { s.to_string() }
}

fn dim(s: &str) -> String {
    if std::io::stderr().is_terminal() { format!("\x1b[2m{s}\x1b[0m") } else { s.to_string() }
}

/// Returns Some(exit code) if a command ran, None to open the GUI.
pub fn run(args: &[String]) -> Option<i32> {
    let cmd = args.get(1)?.as_str();
    let rest = &args[2..];
    let path_arg = || rest.iter().find(|a| !a.starts_with("--")).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    Some(match cmd {
        "-h" | "--help" | "help" => {
            println!("{HELP}");
            0
        }
        "scan" => scan(&path_arg(), rest.iter().any(|a| a == "--history")),
        "hook" => hook(),
        "install-hook" => match repo::install_hook(&root_of(&path_arg())) {
            Ok(p) => {
                println!("installed {}", p.display());
                0
            }
            Err(e) => fail(&e),
        },
        "remove-hook" => match repo::remove_hook(&root_of(&path_arg())) {
            Ok(_) => 0,
            Err(e) => fail(&e),
        },
        "run" => run_cmd(rest),
        "get" => match rest.first().and_then(|r| parse_ref(r)) {
            Some((v, p)) => match client().and_then(|mut c| fetch(&mut c, &mut HashMap::new(), &v, &p)) {
                Ok(val) => {
                    println!("{val}");
                    0
                }
                Err(e) => fail(&e),
            },
            None => fail("usage: git-guard get 1claw://vault/path"),
        },
        _ => return None,
    })
}

fn fail(e: &str) -> i32 {
    eprintln!("{} {e}", red("git-guard:"));
    2
}

fn root_of(p: &Path) -> PathBuf {
    repo::repo_root(p).unwrap_or_else(|| p.to_path_buf())
}

fn scan(p: &Path, history: bool) -> i32 {
    let s = match repo::scan(p, history) {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    for f in &s.findings {
        let wher = match &f.source {
            Source::Tree => format!("{}:{}", f.file, f.hit.line),
            Source::History { commit, date, .. } => format!("{} (history {commit} {date})", f.file),
        };
        println!("{}  {:<16} {}  {}", red("✗"), f.hit.rule, mask(&f.hit.secret), dim(&wher));
    }
    println!("{} secrets in {} files scanned", s.findings.len(), s.files_scanned);
    if s.findings.is_empty() { 0 } else { 1 }
}

fn hook() -> i32 {
    let root = root_of(Path::new("."));
    let hits = match repo::staged(&root) {
        Ok(h) => h,
        Err(e) => return fail(&e),
    };
    if hits.is_empty() {
        return 0;
    }
    eprintln!("{}", red("git-guard: this commit adds secrets, so it was blocked"));
    for (file, h) in &hits {
        eprintln!("  {}  {}:{}  {}", h.rule, file, h.line, mask(&h.secret));
    }
    eprintln!("\nmove them into 1Claw with `git-guard` (the app), or replace them with 1claw://vault/path refs.");
    eprintln!("{}", dim("false alarm? add `git-guard:ignore` to the line, or commit with --no-verify"));
    1
}

pub fn client() -> Result<Client, String> {
    let s = Settings::load();
    let key = std::env::var("ONECLAW_API_KEY").ok().filter(|k| !k.is_empty()).or_else(|| (!s.api_key.is_empty()).then(|| s.api_key.clone()));
    let key = key.ok_or("no 1Claw key: set ONECLAW_API_KEY or tick 'remember me' in the app")?;
    let mut c = Client::new(Credentials {
        base_url: std::env::var("ONECLAW_BASE_URL").unwrap_or(s.base_url),
        kind: if key.starts_with("ocv_") { KeyKind::Agent } else { KeyKind::User },
        api_key: key,
        agent_id: None,
    });
    c.login()?;
    Ok(c)
}

pub fn fetch(c: &mut Client, ids: &mut HashMap<String, String>, vault: &str, path: &str) -> Result<String, String> {
    if ids.is_empty() {
        for v in c.vaults()? {
            ids.insert(v.name.clone(), v.id.clone());
            ids.insert(v.id.clone(), v.id);
        }
    }
    let id = ids.get(vault).ok_or_else(|| format!("no vault called {vault}"))?.clone();
    Ok(c.secret(&id, path).map_err(|e| format!("{vault}/{path}: {e}"))?.value)
}

pub fn parse_env(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') {
                return None;
            }
            let l = l.strip_prefix("export ").unwrap_or(l);
            let (k, v) = l.split_once('=')?;
            let v = v.trim();
            let v = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\''))).unwrap_or(v);
            Some((k.trim().to_string(), v.to_string()))
        })
        .collect()
}

fn run_cmd(rest: &[String]) -> i32 {
    let split = rest.iter().position(|a| a == "--");
    let (opts, cmd) = match split {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (&rest[..0], rest),
    };
    if cmd.is_empty() {
        return fail("usage: git-guard run [--env-file .env] -- your command");
    }
    let mut files: Vec<String> = opts.windows(2).filter(|w| w[0] == "--env-file").map(|w| w[1].clone()).collect();
    if files.is_empty() && Path::new(".env").exists() {
        files.push(".env".into());
    }
    let mut vars: Vec<(String, String)> = std::env::vars().collect();
    for f in &files {
        match std::fs::read_to_string(f) {
            Ok(t) => vars.extend(parse_env(&t)),
            Err(e) => return fail(&format!("{f}: {e}")),
        }
    }
    let refs: Vec<usize> = vars.iter().enumerate().filter(|(_, (_, v))| parse_ref(v).is_some()).map(|(i, _)| i).collect();
    if !refs.is_empty() {
        let mut c = match client() {
            Ok(c) => c,
            Err(e) => return fail(&e),
        };
        let mut ids = HashMap::new();
        for i in refs {
            let (v, p) = parse_ref(&vars[i].1).unwrap();
            match fetch(&mut c, &mut ids, &v, &p) {
                Ok(val) => vars[i].1 = val,
                Err(e) => return fail(&e),
            }
        }
    }
    let status = std::process::Command::new(&cmd[0]).args(&cmd[1..]).env_clear().envs(vars).status();
    match status {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => fail(&format!("{}: {e}", cmd[0])),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn env_parsing() {
        let v = super::parse_env("# c\nexport A=1\nB=\"two words\"\nC='1claw://p/x'\n\nbad line\n");
        assert_eq!(v, vec![("A".into(), "1".into()), ("B".into(), "two words".into()), ("C".into(), "1claw://p/x".into())]);
    }
}
