//! Update check (DESIGN.md §三十三, §一百四十二): which GitHub Release,
//! if any, the App should point the user at, and a short plain-text summary
//! of what changed since the running version.
//!
//! The App fetches `GET /repos/<owner>/<repo>/releases` itself (a thin
//! URLSession shell) and hands the body here with its own version. This
//! module parses the list, compares versions, extracts and sanitizes the
//! highlights across intermediate releases, and returns one decision.
//! Pre-releases count (user, 2026-11-06: "预发布也提示"); drafts never do.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashSet;

/// Only Release pages on GitHub are opened in the browser: a reply that
/// names any other address is treated as no release at all.
const PAGE_PREFIX: &str = "https://github.com/";

/// GitHub releases API default page size (`per_page=20` in Info.plist).
const GITHUB_PAGE_SIZE: usize = 20;

/// Limits enforced in Rust before anything is stored in preferences or
/// handed to Swift UI (DESIGN §142).
pub const MAX_TITLE_CHARS: usize = 40;
pub const RECOMMENDED_TITLE_CHARS: usize = 28;
const MAX_PARSED_PER_RELEASE: usize = 20;
const MAX_PANEL_ITEMS: usize = 3;
const MAX_GROUPS: usize = 3;
const MAX_ITEMS_PER_GROUP: usize = 5;
const MAX_TOTAL_CHARS: usize = 800;

#[derive(Debug, Deserialize)]
struct Release {
    tag_name: Option<String>,
    html_url: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    body: Option<String>,
}

/// A version as tags and CFBundleShortVersionString write it:
/// `v1.2.3`, `1.2`, `0.2.0-beta.1`, `1.0.0+build5`.
#[derive(Debug, Clone)]
pub struct Version {
    core: Vec<u64>,
    pre: Vec<String>,
}

impl Version {
    pub fn parse(text: &str) -> Option<Version> {
        let text = text.trim();
        let text = text.strip_prefix(['v', 'V']).unwrap_or(text);
        // Build metadata never orders versions (SemVer §10).
        let text = text.split('+').next().unwrap_or("");
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        if core.is_empty() {
            return None;
        }
        let core = core
            .split('.')
            .map(|part| {
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                    None
                } else {
                    part.parse::<u64>().ok()
                }
            })
            .collect::<Option<Vec<u64>>>()?;
        let pre = match pre {
            Some(pre) => {
                let ids: Vec<String> = pre.split('.').map(str::to_string).collect();
                if ids.iter().any(|id| id.is_empty()) {
                    return None;
                }
                ids
            }
            None => Vec::new(),
        };
        Some(Version { core, pre })
    }

    /// `1.2` is `1.2.0` again: missing parts count as zero.
    fn core_part(&self, i: usize) -> u64 {
        self.core.get(i).copied().unwrap_or(0)
    }

    /// Canonical numeric core (`1.2` == `1.2.0`), used to match a pre-release
    /// against its corresponding stable release.
    fn core_key(&self) -> Vec<u64> {
        let mut key = self.core.clone();
        while key.len() > 3 && key.last() == Some(&0) {
            key.pop();
        }
        while key.len() < 3 {
            key.push(0);
        }
        key
    }

    pub fn display(&self) -> String {
        let mut core = self.core.clone();
        while core.len() < 3 {
            core.push(0);
        }
        let mut s = core.iter().map(u64::to_string).collect::<Vec<_>>().join(".");
        if !self.pre.is_empty() {
            s.push('-');
            s.push_str(&self.pre.join("."));
        }
        s
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let len = self.core.len().max(other.core.len());
        for i in 0..len {
            match self.core_part(i).cmp(&other.core_part(i)) {
                Ordering::Equal => {}
                unequal => return unequal,
            }
        }
        // A pre-release is lower than the release it leads to (SemVer §11).
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            (false, false) => {}
        }
        for (a, b) in self.pre.iter().zip(other.pre.iter()) {
            let order = match (a.parse::<u64>(), b.parse::<u64>()) {
                (Ok(a), Ok(b)) => a.cmp(&b),
                // Numeric identifiers sort before alphanumeric ones.
                (Ok(_), Err(_)) => Ordering::Less,
                (Err(_), Ok(_)) => Ordering::Greater,
                (Err(_), Err(_)) => a.cmp(b),
            };
            if order != Ordering::Equal {
                return order;
            }
        }
        self.pre.len().cmp(&other.pre.len())
    }
}

/// Equal when they order equal: `1.2` is `1.2.0`.
impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Highlights for one release shown in Settings (and CLI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseGroup {
    pub version: String,
    pub items: Vec<String>,
    pub total: usize,
}

/// Summary of highlights from `current` (exclusive) up to the target release.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSummary {
    /// Releases included in this update span (at least 1).
    pub version_count: usize,
    /// Oldest version in the span when crossing multiple versions and the
    /// list reaches `current` (`!truncated`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_version: Option<String>,
    /// True when the release list page did not reach `current`, so counts
    /// would under-report earlier releases.
    pub truncated: bool,
    /// Up to 3 titles shown in the menu-bar panel (newest first, filled
    /// from earlier releases when the newest has fewer than 3).
    pub panel_items: Vec<String>,
    /// Remaining highlight items across all included releases beyond
    /// `panel_items`; 0 when `truncated` (never reports a false total).
    pub panel_more: usize,
    /// Up to 3 groups (newest first, up to 5 items each) shown in Settings.
    pub groups: Vec<ReleaseGroup>,
    /// Included releases older than the last displayed group; 0 when
    /// `truncated` or when fewer than 3 groups were needed.
    pub older_versions: usize,
}

/// What the App shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// A newer release: its version as shown, the tag, the page to open
    /// (tag page for a single version, releases list when crossing multiple),
    /// whether it is a pre-release, and the bounded highlight summary.
    Newer {
        version: String,
        tag: String,
        url: String,
        prerelease: bool,
        summary: ReleaseSummary,
    },
    /// The newest release is the one the user chose to skip.
    Skipped { version: String },
    /// Nothing newer than this App.
    Current,
    /// The reply was not a release list (private repository, rate limit,
    /// a captive portal page) or this App's version is unreadable.
    Unreadable,
}

/// Result of linting a release-notes Markdown file before publishing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotesCheck {
    /// Raw sanitized titles before display truncation, paired with their
    /// Unicode scalar count.
    pub titles: Vec<(String, usize)>,
    /// Titles that exceed `RECOMMENDED_TITLE_CHARS`.
    pub too_long: Vec<(String, usize)>,
}

impl NotesCheck {
    pub fn is_ok(&self) -> bool {
        !self.titles.is_empty() && self.too_long.is_empty()
    }
}

/// Parses and validates a release-notes Markdown document using the exact
/// same extraction and sanitization logic as the App.
pub fn check_release_notes(body: &str) -> NotesCheck {
    let raw = extract_raw_titles(body);
    let titles: Vec<(String, usize)> = raw
        .into_iter()
        .map(|title| {
            let len = title.chars().count();
            (title, len)
        })
        .collect();
    let too_long = titles
        .iter()
        .filter(|(_, len)| *len > RECOMMENDED_TITLE_CHARS)
        .cloned()
        .collect();
    NotesCheck { titles, too_long }
}

/// Extracts bounded, sanitized highlight titles from one release body.
pub fn parse_highlights(body: &str) -> Vec<String> {
    extract_raw_titles(body)
        .into_iter()
        .map(|title| truncate_title(&title, MAX_TITLE_CHARS))
        .collect()
}

fn extract_raw_titles(body: &str) -> Vec<String> {
    let mut in_section = false;
    let mut out = Vec::new();
    for line in body.lines() {
        if let Some(heading) = parse_heading(line) {
            if in_section {
                break;
            }
            if matches!(heading, "主要变化" | "亮点变化") {
                in_section = true;
            }
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(raw_title) = extract_bullet_bold_title(line) {
            let cleaned = sanitize_title(raw_title);
            if !cleaned.is_empty() {
                out.push(cleaned);
                if out.len() >= MAX_PARSED_PER_RELEASE {
                    break;
                }
            }
        }
    }
    out
}

fn parse_heading(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let title = rest.trim().trim_end_matches('#').trim();
    (!title.is_empty()).then_some(title)
}

fn extract_bullet_bold_title(line: &str) -> Option<&str> {
    // Only top-level bullets (0 or 1 leading space) so nested detail bullets
    // are ignored.
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 1 {
        return None;
    }
    let rest = &line[leading_spaces..];
    let after_bullet = rest.strip_prefix("- ").or_else(|| rest.strip_prefix("* "))?;
    let after_bullet = after_bullet.trim_start();
    let after_open = after_bullet.strip_prefix("**")?;
    let end = after_open.find("**")?;
    let inner = &after_open[..end];
    (!inner.trim().is_empty()).then_some(inner)
}

/// Strips Markdown formatting, HTML-like tags, links, control characters and
/// bidirectional override characters so external release notes only ever
/// appear as plain single-line text.
fn sanitize_title(input: &str) -> String {
    let no_md = strip_markdown(input);
    let mut out = String::with_capacity(no_md.len());
    let mut prev_space = true;
    for ch in no_md.chars() {
        if is_invisible_or_bidi(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
        prev_space = false;
    }
    let trimmed = out.trim().trim_end_matches([':', '：']).trim();
    trimmed.to_string()
}

fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn strip_markdown(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        // Image `![alt](url)` or link `[label](url)`
        if bytes[i] == b'!' && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            if let Some((label, next)) = parse_md_link(input, i + 1) {
                out.push_str(&strip_markdown(label));
                i = next;
                continue;
            }
        }
        if bytes[i] == b'[' {
            if let Some((label, next)) = parse_md_link(input, i) {
                out.push_str(&strip_markdown(label));
                i = next;
                continue;
            }
        }
        // HTML tags or autolinks `<https://...>` / `<script>` / `</a>`
        if bytes[i] == b'<' {
            if let Some(close_rel) = input[i + 1..].find('>') {
                let inside = &input[i + 1..i + 1 + close_rel];
                let looks_like_tag = inside
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'/' || *b == b'!');
                let looks_like_url = inside.contains("://") || inside.starts_with("mailto:");
                if looks_like_tag || looks_like_url {
                    i = i + 1 + close_rel + 1;
                    continue;
                }
            }
        }
        // Backticks and multi-character emphasis / strikethrough markers.
        if bytes[i] == b'`' {
            i += 1;
            continue;
        }
        if i + 1 < bytes.len()
            && ((bytes[i] == b'*' && bytes[i + 1] == b'*')
                || (bytes[i] == b'_' && bytes[i + 1] == b'_')
                || (bytes[i] == b'~' && bytes[i + 1] == b'~'))
        {
            i += 2;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_md_link(input: &str, open_bracket: usize) -> Option<(&str, usize)> {
    let rest = &input[open_bracket + 1..];
    let mut depth = 1usize;
    let mut close_rel = None;
    for (idx, b) in rest.bytes().enumerate() {
        match b {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    close_rel = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let close_rel = close_rel?;
    let label = &rest[..close_rel];
    let after_bracket = open_bracket + 1 + close_rel + 1;
    if !input[after_bracket..].starts_with('(') {
        return None;
    }
    let url_rest = &input[after_bracket + 1..];
    let mut paren_depth = 1usize;
    let mut close_paren = None;
    for (idx, b) in url_rest.bytes().enumerate() {
        match b {
            b'(' => paren_depth += 1,
            b')' => {
                paren_depth -= 1;
                if paren_depth == 0 {
                    close_paren = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let close_paren = close_paren?;
    Some((label, after_bracket + 1 + close_paren + 1))
}

fn truncate_title(title: &str, max_chars: usize) -> String {
    if title.chars().count() <= max_chars {
        return title.to_string();
    }
    let mut truncated: String = title.chars().take(max_chars.saturating_sub(1)).collect();
    while truncated.ends_with(' ') {
        truncated.pop();
    }
    truncated.push('…');
    truncated
}

/// Derives the repository's releases list URL from a validated GitHub
/// release tag URL (`https://github.com/<owner>/<repo>/releases/tag/<tag>` ->
/// `https://github.com/<owner>/<repo>/releases`). Always keeps `PAGE_PREFIX`.
fn releases_list_url(html_url: &str) -> String {
    if !html_url.starts_with(PAGE_PREFIX) {
        return html_url.to_string();
    }
    let Some(pos) = html_url.find("/releases/tag/") else {
        return html_url.to_string();
    };
    let prefix = &html_url[..pos];
    let Some(repo_path) = prefix.strip_prefix(PAGE_PREFIX) else {
        return html_url.to_string();
    };
    let mut parts = repo_path.split('/');
    let valid_segment = |s: &str| {
        !s.is_empty()
            && !s
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#'))
    };
    match (parts.next(), parts.next(), parts.next()) {
        (Some(owner), Some(repo), None) if valid_segment(owner) && valid_segment(repo) => {
            format!("{prefix}/releases")
        }
        _ => html_url.to_string(),
    }
}

struct ParsedRelease {
    version: Version,
    tag: String,
    url: String,
    prerelease: bool,
    body: String,
}

/// Picks the newest non-draft release above `current`, and builds a bounded
/// summary of changes across intermediate releases. `skipped` is the version
/// the user dismissed; a later release still shows, and an earlier skipped
/// release is still included in the multi-version summary because its changes
/// will be installed together.
pub fn decide(current: &str, releases_json: &str, skipped: Option<&str>) -> Decision {
    let Some(current) = Version::parse(current) else {
        return Decision::Unreadable;
    };
    let Ok(releases) = serde_json::from_str::<Vec<Release>>(releases_json) else {
        return Decision::Unreadable;
    };

    let mut valid = Vec::new();
    let mut has_current_or_older = false;
    let mut raw_non_draft_count = 0usize;

    for r in releases {
        if r.draft {
            continue;
        }
        let Some(tag) = r.tag_name else { continue };
        let Some(url) = r.html_url.filter(|u| u.starts_with(PAGE_PREFIX)) else {
            continue;
        };
        let Some(version) = Version::parse(&tag) else {
            continue;
        };
        raw_non_draft_count += 1;
        if version <= current {
            has_current_or_older = true;
            continue;
        }
        valid.push(ParsedRelease {
            version,
            tag,
            url,
            prerelease: r.prerelease,
            body: r.body.unwrap_or_default(),
        });
    }

    // Sort newest first; deduplicate identical versions (preferring one with body).
    valid.sort_by(|a, b| b.version.cmp(&a.version));
    let mut deduped: Vec<ParsedRelease> = Vec::with_capacity(valid.len());
    for item in valid {
        if let Some(last) = deduped.last_mut() {
            if last.version == item.version {
                if last.body.trim().is_empty() && !item.body.trim().is_empty() {
                    *last = item;
                }
                continue;
            }
        }
        deduped.push(item);
    }

    let Some(newest) = deduped.first() else {
        return Decision::Current;
    };
    let target_version = newest.version.clone();
    let target_tag = newest.tag.clone();
    let target_url = newest.url.clone();
    let target_prerelease = newest.prerelease;

    if skipped
        .and_then(Version::parse)
        .is_some_and(|s| s == target_version)
    {
        return Decision::Skipped {
            version: target_version.display(),
        };
    }

    // Stable versions present in (current, target]. A pre-release is listed
    // only when it is the target itself or has no matching stable release.
    let stable_cores: HashSet<Vec<u64>> = deduped
        .iter()
        .filter(|r| !r.prerelease && r.version.pre.is_empty())
        .map(|r| r.version.core_key())
        .collect();

    let included: Vec<&ParsedRelease> = deduped
        .iter()
        .filter(|r| {
            let is_pre = r.prerelease || !r.version.pre.is_empty();
            !is_pre
                || r.version == target_version
                || !stable_cores.contains(&r.version.core_key())
        })
        .collect();

    let version_count = included.len();
    let truncated =
        !has_current_or_older && (version_count > 1 || raw_non_draft_count >= GITHUB_PAGE_SIZE);
    let is_multi = version_count > 1 || truncated;

    let open_url = if is_multi {
        releases_list_url(&target_url)
    } else {
        target_url
    };

    let from_version = if version_count > 1 && !truncated {
        included.last().map(|r| r.version.display())
    } else {
        None
    };

    let mut panel_items: Vec<String> = Vec::new();
    let mut total_highlights = 0usize;
    let mut groups: Vec<ReleaseGroup> = Vec::new();
    let mut last_group_index: Option<usize> = None;
    let mut stored_chars = 0usize;

    for (idx, rel) in included.iter().enumerate() {
        let highlights = parse_highlights(&rel.body);
        if highlights.is_empty() {
            continue;
        }
        let rel_total = highlights.len();
        total_highlights = total_highlights.saturating_add(rel_total);

        if panel_items.len() < MAX_PANEL_ITEMS {
            for title in &highlights {
                if panel_items.len() >= MAX_PANEL_ITEMS {
                    break;
                }
                panel_items.push(title.clone());
            }
        }

        if groups.len() < MAX_GROUPS {
            let mut group_items = Vec::new();
            for title in highlights.into_iter().take(MAX_ITEMS_PER_GROUP) {
                let len = title.chars().count();
                if stored_chars + len > MAX_TOTAL_CHARS && !group_items.is_empty() {
                    break;
                }
                stored_chars += len;
                group_items.push(title);
            }
            if !group_items.is_empty() {
                groups.push(ReleaseGroup {
                    version: rel.version.display(),
                    items: group_items,
                    total: rel_total,
                });
                last_group_index = Some(idx);
            }
        }
    }

    let panel_more = if truncated || panel_items.is_empty() {
        0
    } else {
        total_highlights.saturating_sub(panel_items.len())
    };

    let older_versions = if truncated || groups.len() < MAX_GROUPS {
        0
    } else {
        last_group_index
            .map(|idx| included.len().saturating_sub(idx + 1))
            .unwrap_or(0)
    };

    let summary = ReleaseSummary {
        version_count,
        from_version,
        truncated,
        panel_items,
        panel_more,
        groups,
        older_versions,
    };

    Decision::Newer {
        version: target_version.display(),
        tag: target_tag,
        url: open_url,
        prerelease: target_prerelease,
        summary,
    }
}

/// The decision as the JSON the App reads.
pub fn to_json(decision: &Decision) -> String {
    let value = match decision {
        Decision::Newer {
            version,
            tag,
            url,
            prerelease,
            summary,
        } => {
            let mut map = serde_json::Map::new();
            map.insert("status".into(), serde_json::json!("newer"));
            map.insert("version".into(), serde_json::json!(version));
            map.insert("tag".into(), serde_json::json!(tag));
            map.insert("url".into(), serde_json::json!(url));
            map.insert("prerelease".into(), serde_json::json!(prerelease));
            map.insert("version_count".into(), serde_json::json!(summary.version_count));
            if let Some(from) = &summary.from_version {
                map.insert("from_version".into(), serde_json::json!(from));
            }
            map.insert("truncated".into(), serde_json::json!(summary.truncated));
            map.insert("panel_items".into(), serde_json::json!(summary.panel_items));
            map.insert("panel_more".into(), serde_json::json!(summary.panel_more));
            map.insert("groups".into(), serde_json::json!(summary.groups));
            map.insert("older_versions".into(), serde_json::json!(summary.older_versions));
            serde_json::Value::Object(map)
        }
        Decision::Skipped { version } => {
            serde_json::json!({ "status": "skipped", "version": version })
        }
        Decision::Current => serde_json::json!({ "status": "current" }),
        Decision::Unreadable => serde_json::json!({ "status": "unreadable" }),
    };
    value.to_string()
}

#[cfg(test)]
#[path = "update_check_tests.rs"]
mod tests;
