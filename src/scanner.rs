// Finds things that look like secrets in text.
//
// Specific detectors run first (stripe, aws, github...), the generic
// KEY=value one runs last and only fires on high entropy values, so we don't
// drown people in false positives.

use regex::Regex;
use std::sync::OnceLock;

pub struct Rule {
    pub name: &'static str,
    /// 1Claw secret type to store it as
    pub kind: &'static str,
    re: Regex,
    group: usize,
    generic: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    pub rule: &'static str,
    pub kind: &'static str,
    pub secret: String,
    pub line: usize,
    pub col: usize,
    pub line_text: String,
    /// `STRIPE_KEY` from `STRIPE_KEY=sk_live_...`, if there is one
    pub env_name: Option<String>,
}

fn rules() -> &'static [Rule] {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        let r = |name, kind, pat: &str, group, generic| Rule { name, kind, re: Regex::new(pat).unwrap(), group, generic };
        vec![
            r("Private key", "private_key", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z]+ )*PRIVATE KEY-----", 0, false),
            r("AWS access key", "api_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0, false),
            r("AWS secret key", "api_key", r#"(?i)aws.{0,20}(?:secret|private).{0,20}[=:]\s*['"]?([A-Za-z0-9/+]{40})\b"#, 1, false),
            r("Stripe key", "api_key", r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b", 0, false),
            r("Anthropic key", "api_key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", 0, false),
            r("OpenAI key", "api_key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}", 0, false),
            r("GitHub token", "api_key", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})", 0, false),
            r("Slack token", "api_key", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}", 0, false),
            r("Google API key", "api_key", r"\bAIza[0-9A-Za-z_\-]{35}", 0, false),
            r("SendGrid key", "api_key", r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}", 0, false),
            r("1Claw key", "api_key", r"\b(?:1ck|ocv)_[A-Za-z0-9]{16,}\b", 0, false),
            r("JWT", "generic", r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", 0, false),
            r("Password in URL", "password", r"\b[a-z][a-z0-9+.\-]*://[^:/\s@]+:([^@\s/]{4,})@", 1, false),
            r(
                "Generic secret",
                "generic",
                r##"(?im)^[ \t]*(?:export[ \t]+)?["']?([A-Za-z0-9_.\-]*(?:key|secret|token|password|passwd|pwd|credential)[A-Za-z0-9_.\-]*)["']?[ \t]*[=:][ \t]*["']?([^\s'"#,]{8,})"##,
                2,
                true,
            ),
        ]
    })
}

pub fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts.iter().filter(|c| **c > 0).map(|&c| {
        let p = c as f64 / n;
        -p * p.log2()
    }).sum()
}

pub fn is_placeholder(v: &str) -> bool {
    let l = v.to_lowercase();
    const BAD: &[&str] = &[
        "xxxx", "changeme", "change_me", "your_", "your-", "yourkey", "example", "placeholder", "<", ">", "${", "{{", "dummy",
        "redacted", "****", "1claw://", "process.env", "os.environ", "getenv", "todo", "replace", "insert", "secret_here", "none",
        "null", "undefined", "env(", "vault:",
    ];
    BAD.iter().any(|b| l.contains(b)) || v.chars().all(|c| c == v.chars().next().unwrap_or(' '))
}

fn env_name_before(prefix: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"^\s*(?:export\s+)?["']?([A-Za-z_][A-Za-z0-9_.\-]*)["']?\s*[=:]"#).unwrap());
    re.captures(prefix).map(|c| c[1].to_string())
}

/// Scan one blob of text. `allow` lines containing `git-guard:ignore` are skipped.
pub fn scan(text: &str) -> Vec<Hit> {
    let mut taken: Vec<(usize, usize)> = vec![];
    let mut hits = vec![];
    let line_starts: Vec<usize> = std::iter::once(0).chain(text.match_indices('\n').map(|(i, _)| i + 1)).collect();
    let line_of = |off: usize| match line_starts.binary_search(&off) {
        Ok(i) => i,
        Err(i) => i - 1,
    };
    for rule in rules() {
        for c in rule.re.captures_iter(text) {
            let Some(m) = c.get(rule.group) else { continue };
            let (a, b) = (m.start(), m.end());
            if taken.iter().any(|&(x, y)| a < y && x < b) {
                continue; // something more specific already claimed it
            }
            let value = m.as_str();
            if is_placeholder(value) {
                continue;
            }
            if rule.generic && (entropy(value) < 3.3 || value.len() < 10) {
                continue;
            }
            let li = line_of(a);
            let ls = line_starts[li];
            let le = text[ls..].find('\n').map(|i| ls + i).unwrap_or(text.len());
            let line_text = &text[ls..le];
            if line_text.contains("git-guard:ignore") {
                continue;
            }
            taken.push((a, b));
            let prefix = &text[ls..a.min(le)];
            hits.push(Hit {
                rule: rule.name,
                kind: rule.kind,
                secret: value.to_string(),
                line: li + 1,
                col: a - ls + 1,
                line_text: line_text.trim_end_matches('\r').to_string(),
                env_name: env_name_before(prefix),
            });
        }
    }
    hits.sort_by_key(|h| (h.line, h.col));
    hits
}

/// `sk_live_51Hx…7781` -> `sk_l••••••7781`
pub fn mask(s: &str) -> String {
    let first_line = s.lines().next().unwrap_or(s);
    let n = first_line.chars().count();
    if n <= 8 {
        return "•".repeat(n.max(4));
    }
    let head: String = first_line.chars().take(4).collect();
    let tail: String = first_line.chars().skip(n - 4).collect();
    let more = if s.contains('\n') { " …" } else { "" };
    format!("{head}••••••{tail}{more}")
}

/// stable id for a secret, used by the ignore file. FNV-1a, no extra deps.
pub fn fingerprint(rule: &str, secret: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in rule.bytes().chain([0u8]).chain(secret.bytes()) {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_usual_suspects() {
        let t = "STRIPE_KEY=sk_live_51Hx9QmDEMOkey7781abc\nAWS=AKIAQ3EGRB7XWZ4KJ2PN\ngh = \"ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789\"\n";
        let h = scan(t);
        let names: Vec<_> = h.iter().map(|x| x.rule).collect();
        assert_eq!(names, vec!["Stripe key", "AWS access key", "GitHub token"]);
        assert_eq!(h[0].env_name.as_deref(), Some("STRIPE_KEY"));
        assert_eq!(h[0].line, 1);
        assert_eq!(h[2].line, 3);
    }

    #[test]
    fn password_in_url_only_grabs_the_password() {
        let h = scan("DATABASE_URL=postgres://app:hunter2pass@db:5432/app");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].secret, "hunter2pass");
        assert_eq!(h[0].env_name.as_deref(), Some("DATABASE_URL"));
    }

    #[test]
    fn generic_needs_entropy() {
        assert!(scan("API_KEY=aaaaaaaaaaaaaaaa").is_empty());
        assert!(scan("API_KEY=changeme_please").is_empty());
        assert!(scan("API_KEY=${API_KEY}").is_empty());
        assert_eq!(scan("API_KEY=Zx81kQ2mPa9LwE4tR7yB").len(), 1);
    }

    #[test]
    fn respects_ignore_and_refs() {
        assert!(scan("STRIPE_KEY=sk_live_51Hx9QmDEMOkey7781abc # git-guard:ignore").is_empty());
        assert!(scan("STRIPE_KEY=1claw://production/stripe/key").is_empty());
    }

    #[test]
    fn private_key_block() {
        let t = "x\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END RSA PRIVATE KEY-----\n";
        let h = scan(t);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].kind, "private_key");
        assert_eq!(h[0].line, 2);
    }

    #[test]
    fn anthropic_not_openai() {
        let h = scan("k=sk-ant-api03-aaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(h[0].rule, "Anthropic key");
    }

    #[test]
    fn masking() {
        assert_eq!(mask("sk_live_51Hx9QmDEMOkey7781"), "sk_l••••••7781");
        assert_eq!(mask("abc"), "••••");
    }
}

#[cfg(test)]
mod aws_tests {
    #[test]
    fn aws_secret() {
        let h = super::scan("aws_secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYzQ8vT2mKQq\n");
        assert_eq!(h.iter().map(|x| x.rule).collect::<Vec<_>>(), vec!["AWS secret key"]);
    }
}
