//! 覆写 (profile override) engine.
//!
//! Two forms share one text field, like Clash Party:
//!
//! * **YAML** – deep-merged onto the profile. Mappings merge recursively, other
//!   values replace. Key modifiers: `key!` replaces the whole value instead of
//!   merging, `+key` prepends a list, `key+` appends a list, and `<key>` quotes
//!   a key that itself starts or ends with `+` (e.g. `<+.google.cn>`). The
//!   Clash Verge keys `prepend-rules` / `append-proxies` / … are accepted too.
//! * **JavaScript** – a script defining `function main(config, profileName)`
//!   that returns the modified config. It runs in an isolated QuickJS context
//!   with memory and time limits; `console.log` output is collected.

use rquickjs::{CatchResultExt, CaughtError, Context, Function, Object, Promise, Runtime, Value as JsValue};
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};
use std::time::{Duration, Instant};

#[cfg(not(test))]
const SCRIPT_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const SCRIPT_TIMEOUT: Duration = Duration::from_millis(500);
const SCRIPT_MEMORY: usize = 256 * 1024 * 1024;
const SCRIPT_STACK: usize = 1024 * 1024;
const MAX_LOGS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OverrideKind {
    Yaml,
    Script,
}

impl OverrideKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Script => "script",
        }
    }
}

/// Result of applying an override: the merged config and anything the script logged.
#[derive(Debug, Default)]
pub struct Applied {
    pub logs: Vec<String>,
}

/// A script is recognised by a top-level `main` / `export` / CommonJS export
/// definition (including after UTF-8 BOM, comments, or leading indentation),
/// while text inside YAML block scalars (`|` / `>`) is strictly ignored so
/// YAML documents carrying embedded scripts stay `OverrideKind::Yaml`.
pub fn kind_of(text: &str) -> OverrideKind {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut yaml_block_indent: Option<usize> = None;
    let mut in_js_block_comment = false;

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches(['\r', '\n', ' ', '\t']);
        let indent = leading_indent(line);
        let trimmed = &line[indent..];

        if let Some(parent_indent) = yaml_block_indent {
            if trimmed.is_empty() || indent > parent_indent {
                continue;
            }
            yaml_block_indent = None;
        }

        if !in_js_block_comment && opens_yaml_block_scalar(trimmed) {
            yaml_block_indent = Some(indent);
            continue;
        }

        let cleaned = strip_js_comments_on_line(trimmed, &mut in_js_block_comment);
        let cleaned = cleaned.trim();
        if cleaned.is_empty() {
            continue;
        }
        if is_js_entry_line(cleaned) {
            return OverrideKind::Script;
        }
    }
    OverrideKind::Yaml
}

fn leading_indent(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ' || b == b'\t').count()
}

/// Detects a YAML mapping value or sequence item whose value starts a block
/// scalar (`|`, `>`, `|-`, `|+`, `>-`, `>+`, `|2`, etc.).
fn opens_yaml_block_scalar(trimmed: &str) -> bool {
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
    {
        return false;
    }
    if let Some(after_dash) = trimmed.strip_prefix('-') {
        if after_dash.is_empty() || after_dash.starts_with([' ', '\t']) {
            if is_yaml_block_header(after_dash.trim_start()) {
                return true;
            }
        }
    }
    // Look for `key: <block_header>` (ignore `:` inside quotes).
    let bytes = trimmed.as_bytes();
    let mut quote: Option<u8> = None;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q == b'"' {
                continue;
            }
            if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b':' => {
                let next = bytes.get(i + 1).copied();
                if matches!(next, None | Some(b' ') | Some(b'\t')) {
                    let rest = trimmed[i + 1..].trim_start();
                    if is_yaml_block_header(rest) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn is_yaml_block_header(rest: &str) -> bool {
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if first != '|' && first != '>' {
        return false;
    }
    let mut seen_chomp = false;
    let mut seen_digit = false;
    let mut idx = first.len_utf8();
    for ch in chars {
        match ch {
            '-' | '+' if !seen_chomp => {
                seen_chomp = true;
                idx += ch.len_utf8();
            }
            '1'..='9' if !seen_digit => {
                seen_digit = true;
                idx += ch.len_utf8();
            }
            ' ' | '\t' => {
                let tail = rest[idx..].trim_start();
                return tail.is_empty() || tail.starts_with('#');
            }
            _ => return false,
        }
    }
    true
}

/// Removes `/* ... */` and trailing `// ...` comments from a single line,
/// updating `in_block_comment` across lines. Does not strip inside quotes.
fn strip_js_comments_on_line(line: &str, in_block_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        if *in_block_comment {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
                out.push(' ');
            } else {
                i += 1;
            }
            continue;
        }
        let b = bytes[i];
        if let Some(q) = quote {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
        }
        // Copy UTF-8 char cleanly.
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_keyword<'a>(text: &'a str, kw: &str) -> Option<&'a str> {
    let rest = text.strip_prefix(kw)?;
    if rest.starts_with(char::is_whitespace) {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn is_js_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || matches!(first, '_' | '$'))
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
}

fn parse_export_alias(part: &str) -> Option<(&str, &str)> {
    let mut iter = part.split_whitespace();
    let orig = iter.next()?;
    let as_kw = iter.next()?;
    let alias = iter.next()?;
    if as_kw == "as" && iter.next().is_none() && is_js_ident(orig) && is_js_ident(alias) {
        Some((orig, alias))
    } else {
        None
    }
}

fn strip_export_prefix(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("export")?;
    if rest.starts_with(char::is_whitespace) || rest.starts_with('{') {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn is_main_decl(rest: &str) -> bool {
    let rest = rest.trim_start();
    if let Some(after) = rest.strip_prefix("main") {
        let after = after.trim_start();
        after.starts_with(['(', '='])
    } else {
        false
    }
}

fn is_js_entry_line(line: &str) -> bool {
    let body = if let Some(after_export) = strip_export_prefix(line) {
        if let Some(after_default) = strip_keyword(after_export, "default") {
            // Avoid matching YAML keys like `export default: value`.
            if after_default.starts_with(':') {
                return false;
            }
            if after_default.starts_with(['(', '{', '['])
                || strip_keyword(after_default, "function").is_some()
                || after_default.starts_with("function(")
                || strip_keyword(after_default, "async").is_some()
            {
                return true;
            }
            // `export default main` / `export default config => ...`
            let ident_end = after_default
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
                .count();
            if ident_end > 0 {
                let tail = after_default[ident_end..].trim_start();
                return !tail.starts_with(':');
            }
            return false;
        }
        if let Some(after_brace) = after_export.strip_prefix('{') {
            if let Some(close) = after_brace.find('}') {
                let inside = &after_brace[..close];
                let tail = after_brace[close + 1..].trim_start();
                if tail.starts_with(':') {
                    return false;
                }
                return inside.split(',').any(|part| {
                    let part = part.trim();
                    part == "main"
                        || parse_export_alias(part)
                            .is_some_and(|(_, alias)| matches!(alias, "default" | "main"))
                });
            }
            return false;
        }
        after_export
    } else {
        line
    };

    if let Some(rest) = strip_keyword(body, "function") {
        if is_main_decl(rest) {
            return true;
        }
    }
    if let Some(after_async) = strip_keyword(body, "async") {
        if let Some(rest) = strip_keyword(after_async, "function") {
            if is_main_decl(rest) {
                return true;
            }
        }
    }
    for decl in ["const", "let", "var"] {
        if let Some(rest) = strip_keyword(body, decl) {
            if is_main_decl(rest) {
                return true;
            }
        }
    }

    // CommonJS: `module.exports = ...`, `module.exports.main = ...`, `exports.main = ...`, `exports.default = ...`
    if let Some(rest) = body.strip_prefix("module") {
        let rest = rest.trim_start();
        if let Some(rest) = rest.strip_prefix('.') {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix("exports") {
                let rest = rest.trim_start();
                if rest.starts_with('=') && !rest.starts_with("==") {
                    return true;
                }
                if let Some(rest) = rest.strip_prefix('.') {
                    let rest = rest.trim_start();
                    if let Some(after) = rest.strip_prefix("main").or_else(|| rest.strip_prefix("default")) {
                        let after = after.trim_start();
                        if after.starts_with('=') && !after.starts_with("==") {
                            return true;
                        }
                    }
                }
            }
        }
    }
    if let Some(rest) = body.strip_prefix("exports") {
        let rest = rest.trim_start();
        if let Some(rest) = rest.strip_prefix('.') {
            let rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix("main").or_else(|| rest.strip_prefix("default")) {
                let after = after.trim_start();
                if after.starts_with('=') && !after.starts_with("==") {
                    return true;
                }
            }
        }
    }

    false
}

/// Apply `text` onto `base`. Errors are user-facing Chinese messages.
pub fn apply(base: &mut Value, text: &str, profile_name: &str, parse: impl Fn(&str) -> Result<Value, serde_yaml::Error>) -> Result<Applied, String> {
    if text.trim().is_empty() {
        return Ok(Applied::default());
    }
    match kind_of(text) {
        OverrideKind::Yaml => {
            let overlay = parse(text).map_err(|error| yaml_error(&error))?;
            match overlay {
                Value::Null => {}
                Value::Mapping(map) => merge_mapping(base, &map),
                _ => return Err("YAML 覆写需要是键值对，例如 mixed-port: 7890".to_string()),
            }
            Ok(Applied::default())
        }
        OverrideKind::Script => run_script(base, text, profile_name),
    }
}

/// Validates that a YAML override parses cleanly and is a mapping (or empty/null).
/// Rejects malformed YAML, HTML error pages (parsed as plain strings), and bare lists.
pub fn validate_yaml_override(
    text: &str,
    parse: impl Fn(&str) -> Result<Value, serde_yaml::Error>,
) -> Result<(), String> {
    let overlay = parse(text).map_err(|error| yaml_error(&error))?;
    match overlay {
        Value::Null | Value::Mapping(_) => Ok(()),
        _ => Err("YAML 覆写需要是键值对，例如 mixed-port: 7890".to_string()),
    }
}

fn yaml_error(error: &serde_yaml::Error) -> String {
    match error.location() {
        Some(location) => format!("YAML 第 {} 行第 {} 列有误：{}", location.line(), location.column(), strip_location(&error.to_string())),
        None => format!("YAML 有误：{error}"),
    }
}

fn strip_location(message: &str) -> String {
    match message.find(" at line ") {
        Some(index) => message[..index].to_string(),
        None => message.to_string(),
    }
}

// ── YAML merge ──

enum Op {
    Merge,
    Replace,
    Prepend,
    Append,
}

/// `<name>` is a quoted key; modifiers outside the brackets still apply.
fn unwrap_key(name: &str) -> &str {
    if name.len() >= 2 && name.starts_with('<') && name.ends_with('>') {
        &name[1..name.len() - 1]
    } else {
        name
    }
}

fn parse_key(raw: &str, value: &Value) -> (String, Op) {
    if let Some(name) = raw.strip_suffix('!') {
        return (unwrap_key(name).to_string(), Op::Replace);
    }
    if value.is_sequence() {
        if let Some(name) = raw.strip_prefix('+') {
            return (unwrap_key(name).to_string(), Op::Prepend);
        }
        if let Some(name) = raw.strip_suffix('+') {
            return (unwrap_key(name).to_string(), Op::Append);
        }
    }
    let op = if value.is_mapping() { Op::Merge } else { Op::Replace };
    (unwrap_key(raw).to_string(), op)
}

/// Clash Verge style list keys, only meaningful at the top level.
fn verge_key(raw: &str) -> Option<(&'static str, Op)> {
    Some(match raw {
        "prepend-rules" => ("rules", Op::Prepend),
        "append-rules" => ("rules", Op::Append),
        "prepend-proxies" => ("proxies", Op::Prepend),
        "append-proxies" => ("proxies", Op::Append),
        "prepend-proxy-groups" => ("proxy-groups", Op::Prepend),
        "append-proxy-groups" => ("proxy-groups", Op::Append),
        _ => return None,
    })
}

fn merge_mapping(base: &mut Value, overlay: &Mapping) {
    merge_level(base, overlay, true);
}

fn merge_level(base: &mut Value, overlay: &Mapping, top: bool) {
    if !base.is_mapping() {
        *base = Value::Mapping(Mapping::new());
    }
    for (key, value) in overlay {
        let Some(raw) = key.as_str() else {
            insert(base, key.clone(), value.clone());
            continue;
        };
        let (name, op) = match verge_key(raw).filter(|_| top && value.is_sequence()) {
            Some((name, op)) => (name.to_string(), op),
            None => parse_key(raw, value),
        };
        let key = Value::String(name);
        let map = base.as_mapping_mut().expect("base is a mapping");
        match op {
            Op::Replace => {
                map.insert(key, value.clone());
            }
            Op::Merge => {
                let Some(over) = value.as_mapping() else {
                    map.insert(key, value.clone());
                    continue;
                };
                let slot = map.entry(key).or_insert_with(|| Value::Mapping(Mapping::new()));
                merge_level(slot, over, false);
            }
            Op::Prepend | Op::Append => {
                let items = value.as_sequence().cloned().unwrap_or_default();
                let slot = map.entry(key).or_insert(Value::Null);
                let existing = match std::mem::take(slot) {
                    Value::Sequence(list) => list,
                    _ => Vec::new(),
                };
                *slot = Value::Sequence(if matches!(op, Op::Prepend) {
                    items.into_iter().chain(existing).collect()
                } else {
                    existing.into_iter().chain(items).collect()
                });
            }
        }
    }
}

fn insert(base: &mut Value, key: Value, value: Value) {
    if let Some(map) = base.as_mapping_mut() {
        map.insert(key, value);
    }
}

// ── JavaScript ──

const PRELUDE: &str = r#"
(() => {
  const logs = [];
  const fmt = (v) => {
    if (typeof v === 'string') return v;
    try { return JSON.stringify(v); } catch (_) { return String(v); }
  };
  const push = (level) => (...args) => {
    if (logs.length < 200) logs.push((level ? level + ' ' : '') + args.map(fmt).join(' '));
  };
  globalThis.console = { log: push(''), info: push(''), debug: push(''), warn: push('[warn]'), error: push('[error]') };
  globalThis.__billowLogs = logs;
  globalThis.__billowDefaultExport = undefined;
  globalThis.exports = {};
  globalThis.module = { exports: globalThis.exports };
})();
"#;

const RESOLVE_MAIN: &str = r#"
(() => {
  if (typeof main === 'function') return main;
  const pick = (v) => {
    if (typeof v === 'function') return v;
    if (v && typeof v === 'object') {
      if (typeof v.main === 'function') return v.main;
      if (typeof v.default === 'function') return v.default;
    }
    return undefined;
  };
  return pick(globalThis.__billowDefaultExport)
    || pick(globalThis.module && globalThis.module.exports)
    || pick(globalThis.exports);
})()
"#;

fn advance_escape(source: &str, i: &mut usize) {
    let bytes = source.as_bytes();
    if *i + 1 >= bytes.len() {
        *i = bytes.len();
        return;
    }
    if bytes[*i + 1] == b'\r' && *i + 2 < bytes.len() && bytes[*i + 2] == b'\n' {
        *i += 3;
    } else {
        let ch_len = source[*i + 1..].chars().next().map_or(0, char::len_utf8);
        *i += 1 + ch_len;
    }
}

/// Scans a template literal body starting immediately after `` ` `` or after the
/// closing `}` of a `${...}` interpolation. Returns `true` if paused at `${`.
fn scan_template_chunk(
    source: &str,
    i: &mut usize,
    out: &mut String,
    brace_depth: &mut usize,
    template_stack: &mut Vec<usize>,
) -> bool {
    let bytes = source.as_bytes();
    let start = *i;
    while *i < bytes.len() {
        if bytes[*i] == b'\\' {
            advance_escape(source, i);
            continue;
        }
        if bytes[*i] == b'`' {
            *i += 1;
            out.push_str(&source[start..*i]);
            return false;
        }
        if bytes[*i] == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'{' {
            *i += 2;
            out.push_str(&source[start..*i]);
            template_stack.push(*brace_depth);
            *brace_depth += 1;
            return true;
        }
        *i += 1;
    }
    out.push_str(&source[start..*i]);
    false
}

/// Safely transpiles top-level ESM `export` statements into classic script
/// syntax while preserving line numbers and leaving strings/regexes/comments/
/// nested blocks untouched.
fn prepare_js_source(source: &str) -> String {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len() + 64);
    let mut i = 0;
    let mut brace_depth: usize = 0;
    let mut at_stmt_start = true;
    let mut can_start_regex = true;
    let mut template_stack: Vec<usize> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];

        // Single-line comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&source[start..i]);
            continue;
        }
        // Block comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            } else {
                i = bytes.len();
            }
            out.push_str(&source[start..i]);
            continue;
        }
        // Regex literal when `/` follows a regex-starting token
        if b == b'/' && can_start_regex {
            let start = i;
            i += 1;
            let mut in_class = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' {
                    if i + 1 < bytes.len() && matches!(bytes[i + 1], b'\n' | b'\r') {
                        break;
                    }
                    advance_escape(source, &mut i);
                    continue;
                }
                if matches!(c, b'\n' | b'\r') {
                    break;
                }
                if in_class {
                    if c == b']' {
                        in_class = false;
                    }
                    i += 1;
                } else if c == b'[' {
                    in_class = true;
                    i += 1;
                } else if c == b'/' {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                    break;
                } else {
                    i += 1;
                }
            }
            out.push_str(&source[start..i]);
            at_stmt_start = false;
            can_start_regex = false;
            continue;
        }
        // Single- or double-quoted string (cannot span unescaped newlines in JS)
        if matches!(b, b'\'' | b'"') {
            let quote = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    advance_escape(source, &mut i);
                    continue;
                }
                if matches!(bytes[i], b'\n' | b'\r') {
                    break;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&source[start..i]);
            at_stmt_start = false;
            can_start_regex = false;
            continue;
        }
        // Template literal (may span lines and contain `${...}` expressions)
        if b == b'`' {
            out.push('`');
            i += 1;
            let entered_expr = scan_template_chunk(
                source,
                &mut i,
                &mut out,
                &mut brace_depth,
                &mut template_stack,
            );
            at_stmt_start = false;
            can_start_regex = entered_expr;
            continue;
        }

        if b == b'{' {
            brace_depth += 1;
            out.push('{');
            i += 1;
            at_stmt_start = true;
            can_start_regex = true;
            continue;
        }
        if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            out.push('}');
            i += 1;
            if template_stack.last() == Some(&brace_depth) {
                template_stack.pop();
                let entered_expr = scan_template_chunk(
                    source,
                    &mut i,
                    &mut out,
                    &mut brace_depth,
                    &mut template_stack,
                );
                at_stmt_start = false;
                can_start_regex = entered_expr;
            } else {
                at_stmt_start = true;
                can_start_regex = true;
            }
            continue;
        }
        if b == b';' {
            out.push(';');
            i += 1;
            at_stmt_start = true;
            can_start_regex = true;
            continue;
        }
        if matches!(b, b'\n' | b'\r') {
            out.push(b as char);
            i += 1;
            at_stmt_start = true;
            continue;
        }
        if matches!(b, b' ' | b'\t') {
            out.push(b as char);
            i += 1;
            continue;
        }

        // Identifiers & keywords (including top-level `export`)
        if b.is_ascii_alphabetic() || matches!(b, b'_' | b'$') {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$'))
            {
                i += 1;
            }
            let ident = &source[start..i];

            if ident == "export" && brace_depth == 0 && at_stmt_start {
                let after_export = &source[i..];
                let ws_len = after_export
                    .bytes()
                    .take_while(|&c| c == b' ' || c == b'\t')
                    .count();
                let rest = &after_export[ws_len..];

                if let Some(after_default) = rest.strip_prefix("default") {
                    let is_boundary = !after_default
                        .as_bytes()
                        .first()
                        .is_some_and(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'));
                    if is_boundary {
                        out.push_str("globalThis.__billowDefaultExport =");
                        i += ws_len + "default".len();
                        at_stmt_start = false;
                        can_start_regex = true;
                        continue;
                    }
                }
                if rest.starts_with('{') {
                    // Rewrite single-line `export { main }` or `export { fn as default }`
                    if let Some(close_rel) = rest.find('}') {
                        let inside = &rest[1..close_rel];
                        if !inside.contains('\n') {
                            let mut default_expr = None;
                            let mut main_expr = None;
                            for part in inside.split(',') {
                                let part = part.trim();
                                if let Some((orig, alias)) = parse_export_alias(part) {
                                    if alias == "default" {
                                        default_expr = Some(orig);
                                    } else if alias == "main" {
                                        main_expr = Some(orig);
                                    }
                                }
                            }
                            if let Some(expr) = default_expr.or(main_expr) {
                                out.push_str("globalThis.__billowDefaultExport = ");
                                out.push_str(expr);
                            } else {
                                out.push_str("/* export */");
                            }
                            i += ws_len + close_rel + 1;
                            at_stmt_start = false;
                            can_start_regex = false;
                            continue;
                        }
                    }
                }
                // `export function ...` / `export async function ...` / `export const|let|var ...`
                let is_decl_kw = ["function", "async", "const", "let", "var"].iter().any(|kw| {
                    rest.strip_prefix(kw).is_some_and(|after| {
                        !after
                            .as_bytes()
                            .first()
                            .is_some_and(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'))
                    })
                });
                if is_decl_kw {
                    i += ws_len;
                    at_stmt_start = false;
                    can_start_regex = true;
                    continue;
                }
            }

            out.push_str(ident);
            at_stmt_start = false;
            can_start_regex = matches!(
                ident,
                "return"
                    | "case"
                    | "throw"
                    | "in"
                    | "instanceof"
                    | "typeof"
                    | "void"
                    | "delete"
                    | "new"
                    | "else"
                    | "do"
                    | "yield"
                    | "await"
                    | "of"
            );
            continue;
        }

        // `++` / `--` keep previous regex-start state (postfix `x++ / 2` is division)
        if (b == b'+' || b == b'-') && i + 1 < bytes.len() && bytes[i + 1] == b {
            out.push(b as char);
            out.push(b as char);
            i += 2;
            at_stmt_start = false;
            continue;
        }

        if matches!(
            b,
            b'(' | b'[' | b',' | b':' | b'?' | b'=' | b'!' | b'&' | b'|' | b'^' | b'~' | b'+'
                | b'-' | b'*' | b'%' | b'<' | b'>' | b'/'
        ) {
            out.push(b as char);
            i += 1;
            at_stmt_start = false;
            can_start_regex = true;
            continue;
        }

        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
        at_stmt_start = false;
        can_start_regex = false;
    }

    out
}

fn run_script(base: &mut Value, source: &str, profile_name: &str) -> Result<Applied, String> {
    let input = serde_json::to_string(&*base).map_err(|_| "配置包含脚本无法读取的值（例如非字符串键）".to_string())?;
    let prepared = prepare_js_source(source);
    let runtime = Runtime::new().map_err(|error| format!("脚本引擎启动失败：{error}"))?;
    runtime.set_memory_limit(SCRIPT_MEMORY);
    runtime.set_max_stack_size(SCRIPT_STACK);
    let started = Instant::now();
    runtime.set_interrupt_handler(Some(Box::new(move || started.elapsed() > SCRIPT_TIMEOUT)));
    let context = Context::full(&runtime).map_err(|error| format!("脚本引擎启动失败：{error}"))?;
    let timed_out = || started.elapsed() > SCRIPT_TIMEOUT;

    context.with(|ctx| {
        let describe = |error: CaughtError| {
            if timed_out() {
                return "脚本运行超时，已中止（可能存在死循环）".to_string();
            }
            describe_error(error)
        };
        ctx.eval::<(), _>(PRELUDE).catch(&ctx).map_err(describe)?;
        ctx.eval::<(), _>(prepared).catch(&ctx).map_err(|error| format!("脚本有误：{}", describe(error)))?;
        let main: Function = ctx
            .eval::<JsValue, _>(RESOLVE_MAIN)
            .ok()
            .and_then(|value| value.into_function())
            .ok_or_else(|| "脚本需要定义 function main(config) 并返回修改后的配置".to_string())?;
        let config = ctx.json_parse(input).catch(&ctx).map_err(describe)?;
        let mut result: JsValue = main
            .call((config.clone(), profile_name))
            .catch(&ctx)
            .map_err(|error| format!("main 运行出错：{}", describe(error)))?;
        if let Some(promise) = result.as_promise().cloned() {
            result = drive(&promise).catch(&ctx).map_err(|error| format!("main 运行出错：{}", describe(error)))?;
        }
        if result.is_undefined() {
            // `main` mutated its argument in place and forgot to return it.
            result = config;
        }
        if !result.is_object() || result.is_array() {
            return Err("main 需要返回配置对象".to_string());
        }
        let json = ctx
            .json_stringify(result)
            .catch(&ctx)
            .map_err(describe)?
            .map(|text| text.to_string())
            .transpose()
            .map_err(|error| format!("脚本结果无法读取：{error}"))?
            .ok_or_else(|| "main 需要返回配置对象".to_string())?;
        let value: Value = serde_json::from_str(&json).map_err(|error| format!("脚本结果无法读取：{error}"))?;
        if !value.as_mapping().is_some_and(|map| !map.is_empty()) {
            return Err("main 返回了空配置".to_string());
        }
        *base = value;
        let logs = ctx
            .globals()
            .get::<_, Vec<String>>("__billowLogs")
            .unwrap_or_default()
            .into_iter()
            .take(MAX_LOGS)
            .collect();
        Ok(Applied { logs })
    })
}

fn drive<'js>(promise: &Promise<'js>) -> rquickjs::Result<JsValue<'js>> {
    match promise.finish::<JsValue>() {
        Err(rquickjs::Error::WouldBlock) => Err(rquickjs::Error::new_from_js_message(
            "Promise",
            "value",
            "main 返回的 Promise 没有完成（脚本中不能等待网络或定时器）",
        )),
        other => other,
    }
}

fn describe_error(error: CaughtError) -> String {
    match error {
        CaughtError::Exception(exception) => {
            let message = exception.message().unwrap_or_else(|| "未知错误".to_string());
            match exception.stack().as_deref().and_then(script_line) {
                Some(line) => format!("{message}（第 {line} 行）"),
                None => message,
            }
        }
        CaughtError::Value(value) => value
            .as_string()
            .and_then(|text| text.to_string().ok())
            .or_else(|| value.as_object().map(|_: &Object| "抛出了非 Error 对象".to_string()))
            .unwrap_or_else(|| format!("{value:?}")),
        CaughtError::Error(error) => error.to_string(),
    }
}

/// First `eval_script:LINE:COL` position in a QuickJS stack.
fn script_line(stack: &str) -> Option<u32> {
    stack.lines().find_map(|line| {
        let start = line.find("eval_script:")? + "eval_script:".len();
        let digits: String = line[start..].chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Value, serde_yaml::Error> {
        serde_yaml::from_str(text)
    }

    fn run(base: &str, text: &str) -> Result<Value, String> {
        let mut value: Value = serde_yaml::from_str(base).unwrap();
        apply(&mut value, text, "demo", parse)?;
        Ok(value)
    }

    fn rules(value: &Value) -> Vec<String> {
        value["rules"].as_sequence().unwrap().iter().map(|item| item.as_str().unwrap().to_string()).collect()
    }

    const BASE: &str = "mixed-port: 7890\ndns:\n  enable: true\n  ipv6: true\n  nameserver: [a]\n  nameserver-policy:\n    '+.google.cn': [1.1.1.1]\nrules:\n  - GEOIP,CN,DIRECT\n  - MATCH,proxy\n";

    #[test]
    fn plain_keys_deep_merge_mappings_and_replace_lists() {
        let value = run(BASE, "mixed-port: 7891\ndns:\n  ipv6: false\nrules:\n  - MATCH,DIRECT\n").unwrap();
        assert_eq!(value["mixed-port"], 7891);
        assert_eq!(value["dns"]["ipv6"], false);
        assert_eq!(value["dns"]["enable"], true, "sibling keys survive a merge");
        assert_eq!(rules(&value), ["MATCH,DIRECT"]);
    }

    #[test]
    fn plus_prepends_and_appends_lists() {
        let value = run(BASE, "+rules:\n  - DOMAIN-SUFFIX,corp.com,DIRECT\nrules+:\n  - DOMAIN,tail.com,DIRECT\n").unwrap();
        assert_eq!(rules(&value), ["DOMAIN-SUFFIX,corp.com,DIRECT", "GEOIP,CN,DIRECT", "MATCH,proxy", "DOMAIN,tail.com,DIRECT"]);
        let nested = run(BASE, "dns:\n  +nameserver: [b]\n").unwrap();
        assert_eq!(nested["dns"]["nameserver"], serde_yaml::from_str::<Value>("[b, a]").unwrap());
        let created = run("mixed-port: 1\n", "+rules: ['MATCH,DIRECT']\n").unwrap();
        assert_eq!(rules(&created), ["MATCH,DIRECT"]);
    }

    #[test]
    fn bang_replaces_a_whole_mapping() {
        let value = run(BASE, "dns!:\n  enable: false\n").unwrap();
        assert_eq!(value["dns"], serde_yaml::from_str::<Value>("enable: false").unwrap());
    }

    #[test]
    fn angle_brackets_quote_keys_with_plus() {
        let value = run(BASE, "dns:\n  nameserver-policy:\n    <+.google.cn>: [8.8.8.8]\n    +<+.example.com>: [9.9.9.9]\n").unwrap();
        let policy = &value["dns"]["nameserver-policy"];
        assert_eq!(policy["+.google.cn"], serde_yaml::from_str::<Value>("[8.8.8.8]").unwrap());
        assert_eq!(policy["+.example.com"], serde_yaml::from_str::<Value>("[9.9.9.9]").unwrap());
        let appended = run(BASE, "dns:\n  nameserver-policy:\n    <+.google.cn>+: [8.8.8.8]\n").unwrap();
        assert_eq!(appended["dns"]["nameserver-policy"]["+.google.cn"], serde_yaml::from_str::<Value>("[1.1.1.1, 8.8.8.8]").unwrap());
    }

    #[test]
    fn verge_prepend_keys_are_supported_at_the_top_level() {
        let value = run(BASE, "prepend-rules: ['DOMAIN,a.com,DIRECT']\nappend-rules: ['DOMAIN,z.com,DIRECT']\n").unwrap();
        assert_eq!(rules(&value).first().unwrap(), "DOMAIN,a.com,DIRECT");
        assert_eq!(rules(&value).last().unwrap(), "DOMAIN,z.com,DIRECT");
        assert!(value.get("prepend-rules").is_none());
    }

    #[test]
    fn yaml_errors_report_the_line() {
        let error = run(BASE, "dns:\n  enable: [\n").unwrap_err();
        assert!(error.starts_with("YAML 第"), "{error}");
        assert!(run(BASE, "- a\n").unwrap_err().contains("键值对"));
    }

    #[test]
    fn scripts_are_detected_by_a_top_level_main() {
        assert_eq!(kind_of("function main(config) {\n  return config\n}\n"), OverrideKind::Script);
        assert_eq!(kind_of("// note\nconst main = (config) => config\n"), OverrideKind::Script);
        assert_eq!(kind_of("async function main (c) { return c }"), OverrideKind::Script);
        assert_eq!(kind_of("rules:\n  - MATCH,DIRECT\n"), OverrideKind::Yaml);
        assert_eq!(kind_of("script:\n  code: |\n    function main(c) { return c }\n"), OverrideKind::Yaml);
    }

    #[test]
    fn script_main_edits_the_config_and_logs() {
        let script = "function main(config, name) {\n  console.log('profile', name, config.rules.length)\n  config.rules.unshift('DOMAIN-SUFFIX,corp.com,DIRECT')\n  config['mixed-port'] = 7999\n  return config\n}\n";
        let mut value: Value = serde_yaml::from_str(BASE).unwrap();
        let applied = apply(&mut value, script, "demo", parse).unwrap();
        assert_eq!(rules(&value)[0], "DOMAIN-SUFFIX,corp.com,DIRECT");
        assert_eq!(value["mixed-port"], 7999);
        assert_eq!(applied.logs, ["profile demo 2"]);
    }

    #[test]
    fn script_may_mutate_without_returning_or_be_async() {
        let value = run(BASE, "function main(config) { config.mode = 'global' }").unwrap();
        assert_eq!(value["mode"], "global");
        let value = run(BASE, "async function main(config) { await null; config.mode = 'direct'; return config }").unwrap();
        assert_eq!(value["mode"], "direct");
    }

    #[test]
    fn script_errors_are_reported_with_lines() {
        let error = run(BASE, "function main(config) {\n  return config.missing.value\n}\n").unwrap_err();
        assert!(error.starts_with("main 运行出错"), "{error}");
        assert!(error.contains("第 2 行"), "{error}");
        let syntax = run(BASE, "function main(config) {\n  return config +\n").unwrap_err();
        assert!(syntax.starts_with("脚本有误"), "{syntax}");
        assert!(syntax.contains("行"), "{syntax}");
        assert!(run(BASE, "function main(config) { return [1] }").unwrap_err().contains("配置对象"));
        assert!(run(BASE, "const main = 1\n").unwrap_err().contains("function main"));
    }

    #[test]
    fn runaway_scripts_are_stopped() {
        let error = run(BASE, "function main(config) { while (true) {} }").unwrap_err();
        assert!(error.contains("已中止"), "{error}");
    }

    #[test]
    fn kind_of_recognizes_bom_comments_indented_esm_and_commonjs_while_preserving_yaml_block_scalars() {
        // BOM + comments + indented declarations
        assert_eq!(kind_of("\u{feff}function main(c) { return c }"), OverrideKind::Script);
        assert_eq!(kind_of("/* header\n * comment\n */\n  function main(c) { return c }"), OverrideKind::Script);
        assert_eq!(kind_of("  // indented\n  const main = (c) => c\n"), OverrideKind::Script);
        // ESM exports
        assert_eq!(kind_of("export default function main(c) { return c }"), OverrideKind::Script);
        assert_eq!(kind_of("export default async function(c) { return c }"), OverrideKind::Script);
        assert_eq!(kind_of("export default (c) => c"), OverrideKind::Script);
        assert_eq!(kind_of("export function main(c) { return c }"), OverrideKind::Script);
        assert_eq!(kind_of("export const main = (c) => c"), OverrideKind::Script);
        // CommonJS exports
        assert_eq!(kind_of("module.exports = function(c) { return c }"), OverrideKind::Script);
        assert_eq!(kind_of("module.exports.main = (c) => c"), OverrideKind::Script);
        assert_eq!(kind_of("exports.main = function(c) { return c }"), OverrideKind::Script);

        // YAML block scalars must NEVER be misclassified as Script
        assert_eq!(
            kind_of("script:\n  code: |\n    function main(c) { return c }\n"),
            OverrideKind::Yaml
        );
        assert_eq!(
            kind_of("notes: |-\n  export default function main(c) { return c }\n"),
            OverrideKind::Yaml
        );
        assert_eq!(
            kind_of("items:\n  - >+\n    module.exports = function(c) { return c }\n"),
            OverrideKind::Yaml
        );
        assert_eq!(
            kind_of("export default: true\nrules:\n  - MATCH,DIRECT\n"),
            OverrideKind::Yaml
        );
    }

    #[test]
    fn executes_esm_commonjs_const_and_bom_scripts_in_quickjs() {
        let esm_default = run(BASE, "\u{feff}export default function main(config) {\n  config['mixed-port'] = 7901\n  return config\n}\n").unwrap();
        assert_eq!(esm_default["mixed-port"], 7901);

        let esm_arrow = run(BASE, "export default (config) => ({ ...config, 'mixed-port': 7902 })\n").unwrap();
        assert_eq!(esm_arrow["mixed-port"], 7902);

        let esm_named = run(BASE, "export function main(config) { config['mixed-port'] = 7903; return config }\n").unwrap();
        assert_eq!(esm_named["mixed-port"], 7903);

        let esm_const = run(BASE, "export const main = (config) => { config['mixed-port'] = 7904; return config }\n").unwrap();
        assert_eq!(esm_const["mixed-port"], 7904);

        let plain_const = run(BASE, "const main = (config) => { config['mixed-port'] = 7905; return config }\n").unwrap();
        assert_eq!(plain_const["mixed-port"], 7905);

        let cjs_fn = run(BASE, "module.exports = function(config) { config['mixed-port'] = 7906; return config }\n").unwrap();
        assert_eq!(cjs_fn["mixed-port"], 7906);

        let cjs_obj = run(BASE, "exports.main = (config) => { config['mixed-port'] = 7907; return config }\n").unwrap();
        assert_eq!(cjs_obj["mixed-port"], 7907);

        // String containing "export default" inside body must not be corrupted, and line numbers stay intact
        let str_safe = run(BASE, "export default function main(config) {\n  config.note = 'export default inside string'\n  return config\n}\n").unwrap();
        assert_eq!(str_safe["note"], "export default inside string");

        let err_line = run(BASE, "export default function main(config) {\n  return config.nope.x\n}\n").unwrap_err();
        assert!(err_line.contains("第 2 行"), "line number should be preserved: {err_line}");
    }

    #[test]
    fn transpiles_esm_exports_after_regex_literals_and_detects_export_as_default() {
        // Regex containing quotes (`/'/`, `/["']/`) and unbalanced braces (`/\{/`, `/[{]/`)
        let script_with_regexes = r#"
function stripQuotes(s) {
  return s.replace(/["']/g, '').replace(/'/g, '').replace(/\{/g, '(').replace(/[{]/g, '(');
}
const braceRe = /\{/;
const ratio = 10 / 2 + 6 / 3;
const templ = `brace ${ ({ a: 1 }).a }`;
export default function main(config) {
  config.cleaned = stripQuotes(`"a'b{c"`);
  config.hasBrace = braceRe.test('{');
  config.ratio = ratio;
  config.templ = templ;
  return config;
}
"#;
        assert_eq!(kind_of(script_with_regexes), OverrideKind::Script);
        let value = run(BASE, script_with_regexes).unwrap();
        assert_eq!(value["cleaned"], "ab(c");
        assert_eq!(value["hasBrace"], true);
        assert_eq!(value["ratio"], 7);
        assert_eq!(value["templ"], "brace 1");

        // `export { fn as default }` must be both detected by kind_of and executed cleanly
        let named_as_default = r#"
function customOverride(config) {
  config['mixed-port'] = 7915;
  return config;
}
export { customOverride as default };
"#;
        assert_eq!(kind_of(named_as_default), OverrideKind::Script);
        let value2 = run(BASE, named_as_default).unwrap();
        assert_eq!(value2["mixed-port"], 7915);

        // `export { fn as main }` and `export{ fn as default }` also work, while YAML stays Yaml
        assert_eq!(kind_of("function f(c) { return c }\nexport{ f as default }\n"), OverrideKind::Script);
        assert_eq!(kind_of("function f(c) { return c }\nexport { f as main }\n"), OverrideKind::Script);
        assert_eq!(
            kind_of("notes: |\n  export { fn as default }\n"),
            OverrideKind::Yaml
        );
    }
}
