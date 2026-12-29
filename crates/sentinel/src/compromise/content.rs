//! High-risk content rules for the host-compromise judgement task.
//!
//! Matching runs on raw bytes (`regex::bytes`) so arbitrary binary response
//! payloads never have to be valid UTF-8. Rules are intentionally strong
//! (complete file lines or distinctive credential tokens) so ordinary HTML,
//! JS or JSON pages normally do not trigger a compromise hit; documentation
//! pages that literally include a high-risk example (a PEM header, an AWS
//! example key) still match and leave `evidence_snippet` for operators to
//! triage as a false positive.
//!
//! Every rule has one label. The first matching rule wins; the caller combines
//! the label with the direction and protocol detail into the `evidence`
//! column (for example `shadow_hash,response,200`). The matched line (or a
//! short window around the match) becomes `evidence_snippet`, sanitized with
//! the shared raw-EVE string cleaner and truncated to [`SNIPPET_MAX_BYTES`].

use std::sync::OnceLock;

use regex::bytes::{Regex, RegexBuilder};

use crate::api::alerts::sanitize_string;

/// Maximum length of `evidence_snippet` in UTF-8 bytes.
pub const SNIPPET_MAX_BYTES: usize = 512;
/// Maximum length of the persisted response excerpt in UTF-8 bytes.
pub const EXCERPT_MAX_BYTES: usize = 8 * 1024;

/// One high-risk content rule.
struct Rule {
    label: &'static str,
    regex: Regex,
}

/// Rule label and printable snippet for the first matching rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentMatch {
    /// Stable rule label stored in `compromised_alerts.evidence`.
    pub label: &'static str,
    /// Sanitized printable line/snippet around the match, <= 512 bytes.
    pub snippet: String,
}

/// `(label, regex pattern)` pairs. Order matters: more specific rules first so
/// evidence labels stay precise (for example AWS keys before generic env).
const RULE_TABLE: &[(&str, &str)] = &[
    // --- system accounts ---------------------------------------------------
    (
        "shadow_hash",
        r"(?m)^[A-Za-z0-9_.\-]{1,64}:\$(?:1|2[abxy]?|5|6|y)\$[^\r\n:]{1,512}(?::[0-9]{0,12}){7}\r?$",
    ),
    (
        "shadow_lock",
        r"(?m)^root:(?:\*|!!?):[0-9]{0,12}(?::[0-9]{0,12}){6}\r?$",
    ),
    (
        "passwd_root",
        r"(?m)^[A-Za-z0-9_.\-]{1,64}:[^:\r\n]{0,256}:0:[0-9]{1,10}:[^:\r\n]{0,512}:[^:\r\n]{0,512}:[^:\r\n]{0,512}\r?$",
    ),
    (
        "gshadow_entry",
        r"(?m)^[A-Za-z0-9_.\-]{1,64}:[!*]{1,2}:[^:\r\n]{0,512}:[^:\r\n]{0,512}\r?$",
    ),
    (
        "sudoers_nopasswd",
        r"(?m)^[^\r\n]{0,256}\bNOPASSWD\s*:[^\r\n]{1,}",
    ),
    ("id_root", r"(?i)\b(?:uid|gid)=0\(root\)"),
    ("windows_system", r"(?i)\bNT AUTHORITY\\SYSTEM\b"),
    // --- cloud credentials (service-account JSON runs before private-key header) ---
    (
        "gcp_service_account",
        r#"(?is)"type"\s*:\s*"service_account"[\s\S]{0,8192}"private_key"|"private_key"[\s\S]{0,8192}"type"\s*:\s*"service_account""#,
    ),
    // --- private keys and SSH ---------------------------------------------
    ("private_key", r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----"),
    ("putty_key", r"PuTTY-User-Key-File-[0-9]+"),
    (
        "ssh_key",
        r"\bssh-(?:rsa|ed25519)\s+AAAA[A-Za-z0-9+/=]{20,}",
    ),
    // --- Windows -----------------------------------------------------------
    ("windows_sam", r"(?m)^Administrator:500:[^\r\n]{1,}"),
    (
        "windows_hash",
        r"(?m)^[^:\r\n]{1,64}:[0-9]{1,6}:[A-Fa-f0-9]{32}:[A-Fa-f0-9]{32}:::[^\r\n]*",
    ),
    ("windows_empty_lm", r"(?i)aad3b435b51404eeaad3b435b51404ee"),
    // --- databases ---------------------------------------------------------
    (
        "db_connection_string",
        r#"(?i)\b(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|redis(?:s)?|mssql|sqlserver|jdbc:[a-z0-9]+)://[^\s:/@\r\n"'<>]{0,128}:[^\s@/\r\n"'<>]{1,256}@[^\s\r\n"'<>]{1,}"#,
    ),
    (
        "db_client_config",
        r#"(?is)\[client\][^\[]*?\bpassword\s*=\s*['"]?[^\s'";\r\n]{1,}"#,
    ),
    (
        "pgpass_line",
        r"(?m)^(?:[A-Za-z0-9_.\-]{2,255}(?:\.[A-Za-z0-9_.\-]+)+|localhost|\*):[0-9]{1,5}:[^\s:]{0,255}:[^\s:]{1,255}:[^\r\n:\s]{4,256}\r?$",
    ),
    (
        "db_requirepass",
        r#"(?im)^\s*requirepass\s+['"]?[^\s'"\r\n]{1,256}"#,
    ),
    (
        "sql_credentials",
        r#"(?is)\bIDENTIFIED\s+(?:WITH\s+[A-Za-z0-9_]+\s+)?BY\s+['"][^'"\r\n]{1,256}['"]|\bWITH\s+PASSWORD\s+['"][^'"\r\n]{1,256}['"]|\bINSERT\s+INTO\s+[^\s(]{1,128}\s*\([^)\r\n]{0,1024}\b(?:password|passwd|pwd)\b[^)\r\n]{0,1024}\)\s*VALUES\s*\([^)\r\n]{1,2048}\)"#,
    ),
    (
        "db_env_secret",
        r#"(?im)^\s*(?:DB_PASSWORD|DB_PASS|DBPASS|DATABASE_URL|DATABASE_PASSWORD|MYSQL_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PWD|POSTGRES_PASSWORD|POSTGRESQL_PASSWORD|REDIS_PASSWORD|REDISCLI_AUTH|MONGO_INITDB_ROOT_PASSWORD|MONGO_PASSWORD|MSSQL_SA_PASSWORD|SQLALCHEMY_DATABASE_URI)\s*[=:]\s*['"]?[^\s'";\r\n]{4,512}"#,
    ),
    // --- cloud credentials -------------------------------------------------
    (
        "aws_access_key_id",
        r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b",
    ),
    (
        "aws_secret_access_key",
        r#"(?i)\baws_secret_access_key['"]?\s*[=:]\s*['"]?[A-Za-z0-9/+=]{20,128}"#,
    ),
    ("aliyun_access_key_id", r"\bLTAI[0-9A-Za-z]{12,32}\b"),
    ("tencent_secret_id", r"\bAKID[0-9A-Za-z]{13,40}\b"),
    (
        "azure_storage_connection",
        r"(?i)DefaultEndpointsProtocol=[^;\s]{2,32};[^\r\n]{0,512}AccountName=[^;\s]{1,128};[^\r\n]{0,512}AccountKey=[A-Za-z0-9+/=]{20,}",
    ),
    // --- web / application leaks ------------------------------------------
    (
        "phpinfo",
        r"(?is)PHP\s+Version\s*:?\s*[0-9][\s\S]{0,16384}Loaded\s+Configuration\s+File|Loaded\s+Configuration\s+File[\s\S]{0,16384}PHP\s+Version\s*:?\s*[0-9]",
    ),
    (
        "git_config",
        r"(?is)\[core\][^\[]*?repositoryformatversion\s*=\s*[0-9]",
    ),
    (
        "wp_config",
        r#"(?i)define\s*\(\s*['"](?:DB_PASSWORD|DB_NAME|DB_USER|AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT)['"]\s*,\s*['"][^'"\r\n]{1,256}['"]"#,
    ),
    (
        "web_config_connection",
        r#"(?i)connectionString\s*=\s*["'][^"'\r\n]{0,2048}\bpassword\s*=\s*[^;"'\s]{1,256}"#,
    ),
    (
        "htpasswd",
        r"(?m)^[^\r\n:\s]{1,128}:(?:\$apr1\$[A-Za-z0-9./$]{8,}|\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\{(?:SSHA|SSHA256|SSHA512|SHA)\}[A-Za-z0-9+/=]{10,})",
    ),
    (
        "sql_dump",
        r"(?im)^--\s*(?:MySQL dump|PostgreSQL database dump)\b",
    ),
    (
        "env_secret",
        r#"(?m)^\s*(?:export\s+)?(?:SECRET_KEY|API_KEY|APIKEY|ACCESS_KEY|ACCESS_KEY_ID|APP_KEY|APP_SECRET|CLIENT_SECRET|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|JWT_SECRET|SESSION_SECRET|ENCRYPTION_KEY)\s*=\s*['"]?[^\s'";\r\n]{8,512}"#,
    ),
    // --- common tokens -----------------------------------------------------
    (
        "github_token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b",
    ),
    ("gitlab_token", r"\bglpat-[A-Za-z0-9_\-]{16,255}\b"),
    ("slack_token", r"\bxox[baprs]-[A-Za-z0-9\-]{10,255}\b"),
    (
        "stripe_key",
        r"\b(?:sk_live_|sk_test_|rk_live_)[A-Za-z0-9]{16,255}\b",
    ),
    ("google_api_key", r"\bAIza[0-9A-Za-z_\-]{20,60}\b"),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{20,255}\b"),
];

fn compiled_rules() -> &'static Vec<Rule> {
    static COMPILED: OnceLock<Vec<Rule>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        RULE_TABLE
            .iter()
            .map(|(label, pattern)| Rule {
                label,
                regex: RegexBuilder::new(pattern)
                    .unicode(false)
                    .build()
                    .unwrap_or_else(|err| panic!("invalid content rule {label}: {err}")),
            })
            .collect()
    })
}

/// Return the label of the rules whose patterns compile; used by tests.
#[cfg(test)]
fn labels() -> Vec<&'static str> {
    compiled_rules().iter().map(|rule| rule.label).collect()
}

/// Match `payload` against every high-risk rule and return the first hit.
pub fn match_content(payload: &[u8]) -> Option<ContentMatch> {
    if payload.is_empty() {
        return None;
    }
    for rule in compiled_rules() {
        if let Some(found) = rule.regex.find(payload) {
            return Some(ContentMatch {
                label: rule.label,
                snippet: snippet_from_match(payload, found.start(), found.end()),
            });
        }
    }
    None
}

/// Convert arbitrary bytes to printable ASCII (non-printable bytes become
/// `.`, while tab/CR/LF are kept so line structure survives).
#[must_use]
pub fn bytes_to_printable(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        match byte {
            b'\t' | b'\r' | b'\n' => out.push(char::from(byte)),
            0x20..=0x7e => out.push(char::from(byte)),
            _ => out.push('.'),
        }
    }
    out
}

/// Truncate `text` to at most `max_bytes` UTF-8 bytes on a character boundary.
/// Returns `(truncated_text, was_truncated)`.
#[must_use]
pub fn truncate_utf8(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

/// Printable, sanitized excerpt capped at `max_bytes` UTF-8 bytes.
#[must_use]
pub fn printable_excerpt(bytes: &[u8], max_bytes: usize) -> (String, bool) {
    let printable = bytes_to_printable(bytes);
    let sanitized = sanitize_string(&printable);
    truncate_utf8(&sanitized, max_bytes)
}

fn snippet_from_match(payload: &[u8], match_start: usize, match_end: usize) -> String {
    let line_start = payload[..match_start]
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |index| index + 1);
    let line_end = payload[match_end..]
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(payload.len(), |index| match_end + index);
    let (start, end) = if line_end.saturating_sub(line_start) > 1024 {
        (
            match_start.saturating_sub(256).max(line_start),
            (match_end + 256).min(line_end),
        )
    } else {
        (line_start, line_end)
    };
    let mut line = &payload[start..end];
    if line.last() == Some(&b'\r') {
        line = &line[..line.len() - 1];
    }
    let printable = bytes_to_printable(line);
    let sanitized = sanitize_string(printable.trim());
    let (snippet, _) = truncate_utf8(&sanitized, SNIPPET_MAX_BYTES);
    snippet.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(payload: &str) -> Option<&'static str> {
        match_content(payload.as_bytes()).map(|found| found.label)
    }

    fn assert_hit(payload: &str, label: &str) {
        assert_eq!(hit(payload), Some(label), "payload: {payload:?}");
        let found = match_content(payload.as_bytes()).unwrap();
        assert!(!found.snippet.is_empty(), "empty snippet for {label}");
        assert!(found.snippet.len() <= SNIPPET_MAX_BYTES);
    }

    fn assert_clean(payload: &str) {
        assert_eq!(hit(payload), None, "unexpected hit for: {payload:?}");
    }

    #[test]
    fn rules_compile_and_labels_are_unique() {
        let mut names = labels();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count, "duplicate rule labels");
        assert!(count >= 30, "expected all rule categories: {count}");
    }

    #[test]
    fn system_account_and_identity_rules() {
        assert_hit("root:$6$abcdefgh$klmnop:19000:0:99999:7:::", "shadow_hash");
        assert_hit(
            "admin:$y$j9T$salt$hashaaaaaaaaaaaaaaaaaaaaaaaaa:19000:0:99999:7:::",
            "shadow_hash",
        );
        assert_hit("root:*:19000:0:99999:7:::", "shadow_lock");
        assert_hit("root:!:19000:0:99999:7:::", "shadow_lock");
        assert_hit("root:x:0:0:root:/root:/bin/bash", "passwd_root");
        assert_hit("svc:x:0:1000:service user:/home/svc:/bin/sh", "passwd_root");
        assert_hit("root:*::", "gshadow_entry");
        assert_hit("deploy ALL=(ALL:ALL) NOPASSWD: ALL", "sudoers_nopasswd");
        assert_hit("uid=0(root) gid=0(root) groups=0(root)", "id_root");
        assert_hit("gid=0(root)", "id_root");
        assert_hit("nt authority\\system", "windows_system");
        assert_hit("NT AUTHORITY\\SYSTEM", "windows_system");
        assert_clean("root:x:1000:1000:user:/home/user:/bin/bash");
        assert_clean("root is the superuser account");
    }

    #[test]
    fn private_key_and_ssh_rules() {
        assert_hit(
            concat!("-----BEGIN RSA ", "PRIVATE KEY-----\nMIIE..."),
            "private_key",
        );
        assert_hit(
            concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----"),
            "private_key",
        );
        assert_hit(
            concat!("-----BEGIN ENCRYPTED ", "PRIVATE KEY-----"),
            "private_key",
        );
        assert_hit(concat!("-----BEGIN EC ", "PRIVATE KEY-----"), "private_key");
        assert_hit("PuTTY-User-Key-File-3: ssh-rsa", "putty_key");
        assert_hit(
            concat!("ssh-rsa AAAAB3NzaC1yc2E", "AAAADAQABAAABAQ user@host"),
            "ssh_key",
        );
        assert_hit(
            concat!(
                "ssh-ed25519 ",
                "AAAAC3NzaC1lZDI1NTE5AAAAIabcdefghijklmnop user@host"
            ),
            "ssh_key",
        );
        assert_clean("A public key example: ssh-rsa AAAA");
    }

    #[test]
    fn windows_rules() {
        assert_hit(
            "Administrator:500:NO PASSWORD*********************:31D6CFE0D16AE931B73C59D7E0C089C0:::",
            "windows_sam",
        );
        assert_hit(
            "alice:1001:32ed87bdb5fdc5e9cba88547376818d4:31d6cfe0d16ae931b73c59d7e0c089c0:::",
            "windows_hash",
        );
        assert_hit("aad3b435b51404eeaad3b435b51404ee", "windows_empty_lm");
        assert_clean("Administrator account is disabled on this page");
        assert_clean("alice:1001:not-a-hash:something::: ");
    }

    #[test]
    fn database_rules() {
        assert_hit(
            "mysql://root:s3cretpass@db.internal:3306/app",
            "db_connection_string",
        );
        assert_hit(
            "postgresql://app:p@ssw0rd@db.example.com:5432/app",
            "db_connection_string",
        );
        assert_hit(
            "mongodb+srv://user:pass@cluster.example.net/app",
            "db_connection_string",
        );
        assert_hit("redis://:redispass@cache:6379/0", "db_connection_string");
        assert_hit(
            "jdbc:mysql://user:pass@db:3306/app?useSSL=false",
            "db_connection_string",
        );
        assert_hit(
            "[client]\nuser = app\npassword = s3cr3t\n",
            "db_client_config",
        );
        assert_hit(
            "db.example.com:5432:app:appuser:s3cr3tpass\n",
            "pgpass_line",
        );
        assert_hit("requirepass \"redis-secret\"", "db_requirepass");
        assert_hit(
            "GRANT ALL ON *.* TO 'root'@'%' IDENTIFIED BY 'topsecret'",
            "sql_credentials",
        );
        assert_hit(
            "CREATE ROLE app WITH PASSWORD 'topsecret'",
            "sql_credentials",
        );
        assert_hit(
            "INSERT INTO users (id, password) VALUES (1, 'hash123');",
            "sql_credentials",
        );
        assert_hit("DB_PASSWORD=s3cr3tpass", "db_env_secret");
        assert_hit("DATABASE_URL=postgres://localhost/app", "db_env_secret");
        assert_hit("MYSQL_PASSWORD=verysecret", "db_env_secret");
        assert_hit("POSTGRES_PASSWORD=verysecret", "db_env_secret");
        assert_hit("REDIS_PASSWORD=verysecret", "db_env_secret");
        assert_clean("Visit https://example.com/login?next=/home for details");
        assert_clean("The password field must be at least 8 characters");
        assert_clean("https://api.example.com:8080/status is healthy");
    }

    #[test]
    fn cloud_credential_rules() {
        assert_hit(concat!("AKIA", "IOSFODNN7EXAMPLE"), "aws_access_key_id");
        assert_hit(concat!("ASIA", "IOSFODNN7EXAMPLE"), "aws_access_key_id");
        assert_hit(
            concat!(
                "aws_secret_access_key=",
                "wJalrXUtn",
                "FEMI/K7MDENG/",
                "bPxRfiCYEXAMPLEKEY"
            ),
            "aws_secret_access_key",
        );
        assert_hit(
            concat!(
                r#"{"type": "service_account", "private_key": "#,
                r#""-----BEGIN PRIVATE KEY-----"}"#
            ),
            "gcp_service_account",
        );
        assert_hit(
            concat!("LTAI", "5tDfmR9mWxKq7zQkR8aB"),
            "aliyun_access_key_id",
        );
        assert_hit(
            concat!("AKID", "z8krbsJ5yKBZQpn74WFkmLPx3gnPhESA"),
            "tencent_secret_id",
        );
        assert_hit(
            concat!(
                "DefaultEndpointsProtocol=https;AccountName=acct;",
                "AccountKey=",
                "AbCdEf0123456789+/=",
                "AbCdEf0123456789+/=;",
                "EndpointSuffix=core.windows.net"
            ),
            "azure_storage_connection",
        );
        assert_clean("AKIA is a common prefix in documentation");
    }

    #[test]
    fn web_application_leak_rules() {
        assert_hit("SECRET_KEY=0123456789abcdef", "env_secret");
        assert_hit("API_KEY=abcdef123456", "env_secret");
        assert_hit("CLIENT_SECRET=abcdef123456", "env_secret");
        assert_hit("AUTH_TOKEN=abcdef123456", "env_secret");
        assert_hit(
            "<html>PHP Version 8.2.1 Loaded Configuration File /etc/php.ini</html>",
            "phpinfo",
        );
        assert_hit("[core]\n\trepositoryformatversion = 0", "git_config");
        assert_hit("define('DB_PASSWORD', 's3cr3t-pass');", "wp_config");
        assert_hit(
            "define('AUTH_KEY', 'put-your-unique-phrase-here');",
            "wp_config",
        );
        assert_hit(
            "<add connectionString=\"Server=db;Database=app;User Id=sa;Password=s3cr3t;\" />",
            "web_config_connection",
        );
        assert_hit("admin:$apr1$H6uskkkW$IgXLP6ewTrSuBkTrqE8wj/", "htpasswd");
        assert_hit("admin:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=", "htpasswd");
        assert_hit(
            "admin:$2y$05$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
            "htpasswd",
        );
        assert_hit(
            "admin:$2b$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
            "htpasswd",
        );
        assert_hit(
            "admin:$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
            "htpasswd",
        );
        assert_hit("admin:{SSHA}5en6G6MezRroT3XKqkdPOmY/BfQ==", "htpasswd");
        assert_hit("admin:{SSHA256}5en6G6MezRroT3XKqkdPOmY/BfQ==", "htpasswd");
        assert_hit("admin:{SSHA512}5en6G6MezRroT3XKqkdPOmY/BfQ==", "htpasswd");
        assert_hit("-- MySQL dump 10.13 Distrib 8.0.30", "sql_dump");
        assert_hit("-- PostgreSQL database dump", "sql_dump");
        assert_clean("SECRET_KEY=");
        assert_clean("SECRET_KEY=short");
        assert_clean("<html><body>Welcome to nginx!</body></html>");
        assert_clean(r#"{"status":"ok","items":[1,2,3]}"#);
    }

    #[test]
    fn common_token_rules() {
        assert_hit(
            concat!("ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"),
            "github_token",
        );
        assert_hit(
            concat!(
                "github_pat_",
                "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz"
            ),
            "github_token",
        );
        assert_hit(concat!("glpat-", "abcdefghijklmnop1234"), "gitlab_token");
        assert_hit(concat!("xoxb-", "1234567890-abcdefghij"), "slack_token");
        assert_hit(
            concat!("sk_live_", "abcdefghijklmnopqrstuvwx"),
            "stripe_key",
        );
        assert_hit(
            concat!("AIza", "SyA1234567890abcdefghijklmnopqrstuvw"),
            "google_api_key",
        );
        assert_hit(
            concat!("npm_", "abcdefghijklmnopqrstuvwxyz0123456789"),
            "npm_token",
        );
        assert_clean("ghp_short");
        assert_clean(concat!("the sk_live_ prefix", " is emitted by Stripe"));
    }

    #[test]
    fn ordinary_pages_and_binary_payloads_do_not_match() {
        let page = "<!doctype html><html><head><title>Example Domain</title></head>\
            <body><h1>Example Domain</h1><p>This domain is for use in illustrative \
            examples in documents.</p><p>uid=1000(user) gid=1000(user)</p>\
            <form><input name=\"password\"></form></body></html>";
        assert_clean(page);
        let docs_page = "<!doctype html><html><body><h1>API documentation</h1>\
            <p>Send your api key in the Authorization header. Never commit secrets.</p>\
            <pre>curl -H 'Authorization: Bearer YOUR_TOKEN' https://api.example.com/v1</pre>\
            <p>Example environment variable: API_KEY=replace-with-your-key</p>\
            <p>Connection string example: Server=db;Database=app;User Id=sa</p>\
            <p>The uid=1000(user) gid=1000(user) output is normal for a regular account.</p>\
            </body></html>";
        assert_clean(docs_page);
        let js_bundle = "(()=>{const e={password:\"\",apiKey:\"\",token:null};\
            function t(e){return e&&e.password?\"ok\":\"no\"}\
            const n=[\"admin\",\"user\",\"uid\",\"AKIA\",\"ssh-rsa AAAA\"];\
            console.log(\"example domain docs\",n);})();";
        assert_clean(js_bundle);
        // Documentation pages that include a literal example credential are
        // expected false positives; evidence is recorded for triage.
        assert_hit(
            concat!("<pre>-----BEGIN ", "RSA PRIVATE KEY-----\nMIIE...</pre>"),
            "private_key",
        );
        assert_hit(
            concat!(
                "<p>Example AWS access key: ",
                "AKIA",
                "IOSFODNN7EXAMPLE</p>"
            ),
            "aws_access_key_id",
        );
        let binary: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!(match_content(&binary).is_none());
        // A snippet is sanitized: secret-looking assignments inside a matched
        // line become [REDACTED].
        let found = match_content(b"root:$6$abc$def:19000:0:99999:7:::\n").unwrap();
        assert_eq!(found.label, "shadow_hash");
        assert!(found.snippet.contains("root:$6$"));
        assert!(found.snippet.len() <= SNIPPET_MAX_BYTES);
    }

    #[test]
    fn truncation_respects_utf8_boundaries() {
        let text = "中".repeat(10);
        let (cut, truncated) = truncate_utf8(&text, 8);
        assert!(truncated);
        assert!(cut.len() <= 8);
        assert!(cut.is_char_boundary(cut.len()));
        assert_eq!(cut, "中中");
        let (same, truncated) = truncate_utf8("short", 8);
        assert!(!truncated);
        assert_eq!(same, "short");
    }
}
