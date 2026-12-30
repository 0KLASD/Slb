use std::sync::LazyLock;

use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::{DecodePaddingMode, Engine};
use regex::Regex;
use serde_json::{json, Map, Value};

const BYPASSER_HOST: &str = "bypasser.culturedalliance.workers.dev";
const FREESHARE_HOST: &str = "freeshare.thankyoucloudflare.workers.dev";
const LINKFORGE_HOST: &str = "url.shortners.workers.dev";

const B64_STANDARD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);
const B64_URL_SAFE: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

static INPUT_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<input\b[^>]*>").unwrap());
static MATH_Q_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)class\s*=\s*["'][^"']*\bmath-q\b[^"']*["'][^>]*>(.*?)</"#).unwrap()
});
static HTML_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<[^>]+>").unwrap());
static MATH_EXPR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(-?\d+)\s*([-+*x×÷/])\s*(-?\d+)").unwrap());
static JS_POW_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"var\s+s\s*=\s*["']([^"']*)["']"#).unwrap());
static INT_STRING_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^-?\d+$").unwrap());
static START_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(https?://(?:t|telegram)\.me/[^?\s]+)\?start=(pt8ojq_[A-Za-z0-9_-]+)$")
        .unwrap()
});
static GET_ID_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^get-\d+$").unwrap());
static FIRSTP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)var\s+firstp\s*=\s*\{.*?\burl\s*:\s*["']([^"']+)["']"#).unwrap()
});
static FIRSTP_ASSIGN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)firstp\.url\s*=\s*["']([^"']+)["']"#).unwrap());
static TELEGRAM_DIRECT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^https?://(?:t|telegram)\.me/").unwrap());
static AD_INVITE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^https?://(?:t|telegram)\.me/\+").unwrap());
static CATBOX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^https?://files\.catbox\.moe/").unwrap());

#[derive(serde::Serialize)]
struct PingResponse<'a> {
    ok: bool,
    service: &'a str,
    version: &'a str,
}

pub fn handle_line(line: &str) -> Value {
    match serde_json::from_str::<Value>(line) {
        Ok(Value::Object(request)) => match dispatch(&request) {
            Ok(response) => response,
            Err(error) => error_response(error),
        },
        Ok(_) => error_response("request must be a JSON object"),
        Err(error) => error_response(format!("invalid JSON: {error}")),
    }
}

fn error_response(message: impl Into<String>) -> Value {
    json!({"ok": false, "error": message.into()})
}

fn dispatch(request: &Map<String, Value>) -> Result<Value, String> {
    let op = request
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing or invalid string field: op".to_string())?;
    match op {
        "ping" => serde_json::to_value(PingResponse {
            ok: true,
            service: "rust-core",
            version: "0.1.0",
        })
        .map_err(|error| error.to_string()),
        "decode_b64" => op_decode_b64(request),
        "fnv" => op_fnv(request),
        "bypasser_gate" => op_bypasser_gate(request),
        "bypasser_completion" => op_bypasser_completion(request),
        "normalize_telegram" => op_normalize_telegram(request),
        "firstp_decode" => op_firstp_decode(request),
        "validate_destination" => op_validate_destination(request),
        other => Err(format!("unknown op: {other}")),
    }
}

fn required_str<'a>(request: &'a Map<String, Value>, key: &str) -> Result<&'a str, String> {
    request
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing or invalid string field: {key}"))
}

fn op_decode_b64(request: &Map<String, Value>) -> Result<Value, String> {
    let value = required_str(request, "value")?;
    let bytes = decode_b64_bytes(value)?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok(json!({"ok": true, "text": text}))
}

fn op_fnv(request: &Map<String, Value>) -> Result<Value, String> {
    let text = required_str(request, "text")?;
    Ok(json!({"ok": true, "proof": fnv1a_utf16(text)}))
}

fn op_bypasser_gate(request: &Map<String, Value>) -> Result<Value, String> {
    let html = required_str(request, "html")?;
    let ct_raw = extract_hidden_input(html, "ct")
        .ok_or_else(|| "missing hidden input named ct".to_string())?;
    let ct = html_unescape(&ct_raw);
    let payload = decode_ct_payload(&ct).unwrap_or(Value::Null);

    let (payload_answer, raw_ans) = payload_ans(&payload);
    let payload_pow = payload
        .get("pow")
        .and_then(Value::as_str)
        .map(str::to_string);

    let answer = match payload_answer {
        Some(answer) => answer,
        None => extract_math_answer(html)
            .ok_or_else(|| "could not determine bypasser math answer".to_string())?,
    };

    let pow = match payload_pow {
        Some(pow) => pow,
        None => JS_POW_RE
            .captures(html)
            .map(|captures| captures[1].to_string())
            .ok_or_else(|| "could not determine bypasser pow".to_string())?,
    };

    let proof = fnv1a_utf16(&pow);
    Ok(json!({
        "ok": true,
        "ct": ct,
        "answer": answer,
        "proof": proof,
        "pow": pow,
        "ans": raw_ans,
    }))
}

fn op_bypasser_completion(request: &Map<String, Value>) -> Result<Value, String> {
    let url = required_str(request, "url")?;
    let parsed = parse_http_url(url).ok_or_else(|| "invalid URL".to_string())?;
    if parsed.host != BYPASSER_HOST {
        return Err("unexpected bypasser host".to_string());
    }

    let rest = parsed
        .path
        .strip_prefix("/c/")
        .ok_or_else(|| "unexpected bypasser path".to_string())?;
    let part = rest.strip_suffix('/').unwrap_or(rest);
    if part.is_empty() || part.contains('/') {
        return Err("invalid bypasser completion path".to_string());
    }

    if !part.contains('.') {
        return Ok(json!({
            "ok": true,
            "kind": "token",
            "token": part,
            "destination": Value::Null,
        }));
    }

    let fragment = part.split('.').next().unwrap_or("");
    let bytes = decode_b64_bytes(fragment)?;
    let text = utf8_ignore(&bytes);
    let data: Value = serde_json::from_str(&text)
        .map_err(|_| "invalid bypasser completion payload".to_string())?;
    let destination = data
        .get("d")
        .and_then(Value::as_str)
        .ok_or_else(|| "bypasser completion payload has no destination".to_string())?;

    if !TELEGRAM_DIRECT_RE.is_match(destination)
        || AD_INVITE_RE.is_match(destination)
        || CATBOX_RE.is_match(destination)
    {
        return Err("invalid bypasser completion destination".to_string());
    }

    Ok(json!({
        "ok": true,
        "kind": "decoded",
        "destination": destination,
        "token": Value::Null,
    }))
}

fn op_normalize_telegram(request: &Map<String, Value>) -> Result<Value, String> {
    let url = required_str(request, "url")?;
    let (normalized, changed) = normalize_telegram_url(url);
    let start = extract_query_start(&normalized);
    Ok(json!({
        "ok": true,
        "url": normalized,
        "start": start,
        "changed": changed,
    }))
}

fn op_firstp_decode(request: &Map<String, Value>) -> Result<Value, String> {
    let html = required_str(request, "html")?;
    let captures = FIRSTP_RE
        .captures(html)
        .or_else(|| FIRSTP_ASSIGN_RE.captures(html))
        .ok_or_else(|| "firstp url not found".to_string())?;
    let raw = html_unescape(&captures[1]).replace("\\/", "/");
    let destination = firstp_destination(&raw);
    Ok(json!({
        "ok": true,
        "raw": raw,
        "destination": destination,
    }))
}

fn op_validate_destination(request: &Map<String, Value>) -> Result<Value, String> {
    let url = required_str(request, "url")?;
    let (valid, reason) = match check_destination(url) {
        Ok(()) => (true, "allowed".to_string()),
        Err(reason) => (false, reason),
    };
    Ok(json!({
        "ok": true,
        "valid": valid,
        "reason": reason,
    }))
}

fn decode_b64_bytes(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = input
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }

    let normalized = cleaned.replace('-', "+").replace('_', "/");
    if let Ok(bytes) = B64_STANDARD.decode(normalized.as_bytes()) {
        return Ok(bytes);
    }
    if let Ok(bytes) = B64_URL_SAFE.decode(cleaned.as_bytes()) {
        return Ok(bytes);
    }
    Err("invalid base64".to_string())
}

fn utf8_ignore(bytes: &[u8]) -> String {
    let mut output = String::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                output.push_str(text);
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                if valid > 0 {
                    if let Ok(text) = std::str::from_utf8(&rest[..valid]) {
                        output.push_str(text);
                    }
                }
                match error.error_len() {
                    Some(invalid_len) => rest = &rest[valid + invalid_len..],
                    None => break,
                }
            }
        }
    }
    output
}

fn fnv1a_utf16(text: &str) -> String {
    let mut hash: u32 = 2_166_136_261;
    for unit in text.encode_utf16() {
        hash ^= u32::from(unit);
        hash = hash.wrapping_mul(16_777_619);
    }
    format!("{hash:x}")
}

fn decode_ct_payload(ct: &str) -> Option<Value> {
    let fragment = ct.split('.').next().unwrap_or(ct);
    let bytes = decode_b64_bytes(fragment).ok()?;
    let text = utf8_ignore(&bytes);
    serde_json::from_str(&text).ok()
}

fn payload_ans(payload: &Value) -> (Option<String>, Value) {
    match payload.get("ans") {
        Some(Value::Number(number)) => {
            if let Some(value) = number.as_i64() {
                (Some(value.to_string()), Value::Number(number.clone()))
            } else if let Some(value) = number.as_u64() {
                (Some(value.to_string()), Value::Number(number.clone()))
            } else {
                (None, Value::Null)
            }
        }
        Some(Value::String(value)) => {
            let trimmed = value.trim();
            if INT_STRING_RE.is_match(trimmed) {
                (Some(trimmed.to_string()), Value::String(value.clone()))
            } else {
                (None, Value::Null)
            }
        }
        _ => (None, Value::Null),
    }
}

fn extract_math_answer(html: &str) -> Option<String> {
    let captures = MATH_Q_RE.captures(html)?;
    let stripped = HTML_TAG_RE.replace_all(&captures[1], " ");
    let text = html_unescape(&stripped);
    let expression = MATH_EXPR_RE.captures(&text)?;
    let left: i128 = expression[1].parse().ok()?;
    let op = expression[2].chars().next()?;
    let right: i128 = expression[3].parse().ok()?;
    compute_math(left, right, op)
}

fn compute_math(left: i128, right: i128, op: char) -> Option<String> {
    match op {
        '+' => left.checked_add(right).map(|value| value.to_string()),
        '-' => left.checked_sub(right).map(|value| value.to_string()),
        '*' | 'x' | '×' => left.checked_mul(right).map(|value| value.to_string()),
        '/' | '÷' => {
            if right == 0 {
                return None;
            }
            let value = (left as f64) / (right as f64);
            if !value.is_finite() {
                return None;
            }
            if value.fract() == 0.0 {
                if value >= (i128::MIN as f64) && value <= (i128::MAX as f64) {
                    Some(format!("{}", value as i128))
                } else {
                    Some(value.to_string())
                }
            } else {
                Some(value.to_string())
            }
        }
        _ => None,
    }
}

fn extract_hidden_input(html: &str, target: &str) -> Option<String> {
    let mut fallback = None;
    for tag in INPUT_TAG_RE.find_iter(html) {
        let attrs = parse_html_attrs(tag.as_str());
        let matches_name = attrs
            .iter()
            .any(|(name, value)| name == "name" && value == target);
        if !matches_name {
            continue;
        }

        let input_type = attrs
            .iter()
            .find(|(name, _)| name == "type")
            .map(|(_, value)| value.trim().to_ascii_lowercase());
        let value = attrs
            .iter()
            .find(|(name, _)| name == "value")
            .map(|(_, value)| value.clone())
            .unwrap_or_default();

        match input_type.as_deref() {
            Some("hidden") => return Some(value),
            None => {
                if fallback.is_none() {
                    fallback = Some(value);
                }
            }
            _ => {}
        }
    }
    fallback
}

fn parse_html_attrs(tag: &str) -> Vec<(String, String)> {
    let bytes = tag.as_bytes();
    let mut index = 0;
    if index < bytes.len() && bytes[index] == b'<' {
        index += 1;
    }
    while index < bytes.len()
        && !is_html_space(bytes[index])
        && bytes[index] != b'>'
        && bytes[index] != b'/'
    {
        index += 1;
    }

    let mut attrs = Vec::new();
    while index < bytes.len() {
        while index < bytes.len() && (is_html_space(bytes[index]) || bytes[index] == b'/') {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] == b'>' {
            break;
        }

        let name_start = index;
        while index < bytes.len()
            && !is_html_space(bytes[index])
            && bytes[index] != b'='
            && bytes[index] != b'>'
            && bytes[index] != b'/'
        {
            index += 1;
        }
        let name = tag[name_start..index].to_ascii_lowercase();
        while index < bytes.len() && is_html_space(bytes[index]) {
            index += 1;
        }

        let mut value = String::new();
        if index < bytes.len() && bytes[index] == b'=' {
            index += 1;
            while index < bytes.len() && is_html_space(bytes[index]) {
                index += 1;
            }
            if index < bytes.len() && (bytes[index] == b'"' || bytes[index] == b'\'') {
                let quote = bytes[index];
                index += 1;
                let value_start = index;
                while index < bytes.len() && bytes[index] != quote {
                    index += 1;
                }
                value = tag[value_start..index].to_string();
                if index < bytes.len() && bytes[index] == quote {
                    index += 1;
                }
            } else {
                let value_start = index;
                while index < bytes.len() && !is_html_space(bytes[index]) && bytes[index] != b'>' {
                    index += 1;
                }
                value = tag[value_start..index].to_string();
            }
        }

        if !name.is_empty() {
            attrs.push((name, value));
        }
    }
    attrs
}

fn is_html_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

fn html_unescape(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(position) = rest.find('&') {
        output.push_str(&rest[..position]);
        let after = &rest[position + 1..];
        if let Some((decoded, consumed)) = parse_html_entity(after) {
            output.push(decoded);
            rest = &after[consumed..];
        } else {
            output.push('&');
            rest = after;
        }
    }
    output.push_str(rest);
    output
}

fn parse_html_entity(after_ampersand: &str) -> Option<(char, usize)> {
    if after_ampersand.is_empty() {
        return None;
    }

    if let Some(rest) = after_ampersand.strip_prefix('#') {
        let bytes = rest.as_bytes();
        let hexadecimal = matches!(bytes.first().copied(), Some(b'x' | b'X'));
        let digits_start = usize::from(hexadecimal);
        let mut index = digits_start;
        while index < bytes.len()
            && if hexadecimal {
                bytes[index].is_ascii_hexdigit()
            } else {
                bytes[index].is_ascii_digit()
            }
        {
            index += 1;
        }
        if index == digits_start {
            return None;
        }
        let code = u32::from_str_radix(
            &rest[digits_start..index],
            if hexadecimal { 16 } else { 10 },
        )
        .ok()?;
        let consumed_rest = if index < bytes.len() && bytes[index] == b';' {
            index + 1
        } else {
            index
        };
        let decoded = match char::from_u32(code) {
            Some('\0') | None => '\u{fffd}',
            Some(value) => value,
        };
        return Some((decoded, 1 + consumed_rest));
    }

    let bytes = after_ampersand.as_bytes();
    let mut index = 0;
    while index < bytes.len() && bytes[index].is_ascii_alphanumeric() {
        index += 1;
    }
    if index == 0 || index >= bytes.len() || bytes[index] != b';' {
        return None;
    }
    let name = &after_ampersand[..index];
    let decoded = match name {
        "amp" | "AMP" => '&',
        "lt" | "LT" => '<',
        "gt" | "GT" => '>',
        "quot" | "QUOT" => '"',
        "apos" => '\'',
        "nbsp" => '\u{00a0}',
        "sol" => '/',
        "plus" => '+',
        "minus" => '\u{2212}',
        "times" => '×',
        "divide" => '÷',
        "colon" => ':',
        "equals" => '=',
        "quest" => '?',
        "num" => '#',
        "percnt" => '%',
        "commat" => '@',
        "lowbar" => '_',
        "period" => '.',
        "comma" => ',',
        "ast" => '*',
        "lpar" => '(',
        "rpar" => ')',
        "excl" => '!',
        "semi" => ';',
        "copy" | "COPY" => '©',
        "reg" | "REG" => '®',
        "trade" => '™',
        "hellip" => '…',
        "mdash" => '—',
        "ndash" => '–',
        "lsquo" => '‘',
        "rsquo" => '’',
        "ldquo" => '“',
        "rdquo" => '”',
        "euro" => '€',
        "pound" => '£',
        _ => return None,
    };
    Some((decoded, index + 1))
}

fn normalize_telegram_url(url: &str) -> (String, bool) {
    let Some(captures) = START_URL_RE.captures(url) else {
        return (url.to_string(), false);
    };
    let base = &captures[1];
    let start = &captures[2];
    let payload = if start.starts_with("pt8ojq_pt8ojq_") {
        &start[14..]
    } else {
        &start[7..]
    };

    if decode_get_id(payload).is_some() {
        return (url.to_string(), false);
    }

    let core = payload.strip_suffix('_').unwrap_or(payload);
    if !core.is_empty() {
        let candidate = &core[..core.len() - 1];
        if decode_get_id(candidate).is_some() {
            let repaired = format!("pt8ojq_{candidate}_");
            return (format!("{base}?start={repaired}"), true);
        }
    }
    (url.to_string(), false)
}

fn decode_get_id(payload: &str) -> Option<String> {
    let core = payload.strip_suffix('_').unwrap_or(payload);
    if core.is_empty() || core.len() % 4 == 1 {
        return None;
    }
    let bytes = decode_b64_bytes(core).ok()?;
    let text = utf8_ignore(&bytes);
    if GET_ID_RE.is_match(&text) {
        Some(text)
    } else {
        None
    }
}

fn extract_query_start(url: &str) -> Option<String> {
    let question = url.find('?')?;
    let hash = url.find('#').unwrap_or(url.len());
    if question > hash {
        return None;
    }
    let query = &url[question + 1..hash];
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(key, true) == "start" {
            let value = percent_decode(value, true);
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn percent_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len()
                && bytes[index + 1].is_ascii_hexdigit()
                && bytes[index + 2].is_ascii_hexdigit() =>
            {
                let high = hex_value(bytes[index + 1]);
                let low = hex_value(bytes[index + 2]);
                output.push((high << 4) | low);
                index += 3;
            }
            b'+' if plus_as_space => {
                output.push(b' ');
                index += 1;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

fn firstp_destination(raw: &str) -> String {
    if let Some(value) = query_param_raw(raw, "eduuniversty") {
        let candidates = [
            value.to_string(),
            percent_decode(value, false),
            percent_decode(value, true),
        ];
        for candidate in candidates {
            if let Ok(bytes) = decode_b64_bytes(&candidate) {
                let decoded = utf8_ignore(&bytes);
                if is_http_url(&decoded) {
                    return decoded;
                }
            }
        }
    }
    raw.to_string()
}

fn query_param_raw<'a>(url: &'a str, key: &str) -> Option<&'a str> {
    let question = url.find('?')?;
    let hash = url.find('#').unwrap_or(url.len());
    if question > hash {
        return None;
    }
    let query = &url[question + 1..hash];
    for pair in query.split('&') {
        let (pair_key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if pair_key == key {
            return Some(value);
        }
    }
    None
}

fn check_destination(url: &str) -> Result<(), String> {
    let parsed = parse_http_url(url).ok_or_else(|| "not http(s)".to_string())?;

    if AD_INVITE_RE.is_match(url)
        || ((parsed.host == "t.me" || parsed.host == "telegram.me")
            && parsed.path.starts_with("/+"))
    {
        return Err("telegram invite".to_string());
    }
    if CATBOX_RE.is_match(url) || parsed.host == "files.catbox.moe" {
        return Err("catbox placeholder".to_string());
    }

    let host = parsed.host.as_str();
    let intermediate = host == "arolinks.com"
        || host.ends_with(".arolinks.com")
        || host == FREESHARE_HOST
        || host == "vplink.in"
        || host.ends_with(".vplink.in")
        || host == "remso.xyz"
        || host.ends_with(".remso.xyz")
        || host == BYPASSER_HOST
        || host == LINKFORGE_HOST;
    if intermediate {
        return Err(format!("intermediate host: {host}"));
    }
    Ok(())
}

struct ParsedHttpUrl<'a> {
    host: String,
    path: &'a str,
}

fn parse_http_url(url: &str) -> Option<ParsedHttpUrl<'_>> {
    let bytes = url.as_bytes();
    let rest_start = if bytes
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
    {
        8
    } else if bytes
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"http://"))
    {
        7
    } else {
        return None;
    };
    let rest = &url[rest_start..];
    let authority_end = rest
        .find(|ch| matches!(ch, '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return None;
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, value)| value)
        .unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }

    let host = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let close = after_bracket.find(']')?;
        let port = &after_bracket[close + 1..];
        if !port.is_empty() {
            let port = port.strip_prefix(':')?;
            if !port.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
        }
        host_port[..close + 2].to_ascii_lowercase()
    } else {
        let host = match host_port.rsplit_once(':') {
            Some((host, port)) => {
                if !port.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                host
            }
            None => host_port,
        };
        if host.is_empty()
            || host
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte < 0x20 || byte == 0x7f)
        {
            return None;
        }
        host.to_ascii_lowercase()
    };

    let after_authority = &rest[authority_end..];
    let path_end = after_authority
        .find(|ch| matches!(ch, '?' | '#'))
        .unwrap_or(after_authority.len());
    let path = &after_authority[..path_end];
    Some(ParsedHttpUrl { host, path })
}

fn is_http_url(value: &str) -> bool {
    starts_with_ascii_ci(value, "http://") || starts_with_ascii_ci(value, "https://")
}

fn starts_with_ascii_ci(value: &str, prefix: &str) -> bool {
    value
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    fn call(request: Value) -> Value {
        handle_line(&request.to_string())
    }

    fn b64url(value: &str) -> String {
        URL_SAFE_NO_PAD.encode(value.as_bytes())
    }

    #[test]
    fn ping_and_protocol_errors() {
        assert_eq!(
            call(json!({"op": "ping"})),
            json!({"ok": true, "service": "rust-core", "version": "0.1.0"})
        );

        let unknown = call(json!({"op": "missing"}));
        assert_eq!(unknown["ok"], false);
        assert!(unknown["error"].as_str().unwrap().contains("unknown op"));

        let missing_op = call(json!({"text": "x"}));
        assert_eq!(missing_op["ok"], false);

        let non_object = handle_line("[1,2,3]");
        assert_eq!(non_object["ok"], false);

        let bad_json = handle_line("{not json");
        assert_eq!(bad_json["ok"], false);
        assert!(bad_json["error"].as_str().unwrap().contains("invalid JSON"));
    }

    #[test]
    fn fnv_known_checks() {
        let cases = [
            ("", "811c9dc5"),
            ("a", "e40c292c"),
            ("foobar", "bf9cf968"),
            ("hello", "4f9f2cab"),
            ("abc", "1a47e90b"),
            ("héllo", "f1e5b55f"),
            ("😀", "cb31c4b8"),
        ];
        for (text, expected) in cases {
            let response = call(json!({"op": "fnv", "text": text}));
            assert_eq!(response["ok"], true, "text={text:?}");
            assert_eq!(response["proof"], expected, "text={text:?}");
        }
    }

    #[test]
    fn decode_b64_variants() {
        let cases = [
            ("aGVsbG8gd29ybGQ=", "hello world"),
            ("aGVsbG8gd29ybGQ", "hello world"),
            ("Pz8_", "???"),
            ("Pz8-", "??>"),
            ("Pz8/", "???"),
            ("Pz8+", "??>"),
            ("Pz8=", "??"),
            ("", ""),
        ];
        for (value, expected) in cases {
            let response = call(json!({"op": "decode_b64", "value": value}));
            assert_eq!(response["ok"], true, "value={value:?}");
            assert_eq!(response["text"], expected, "value={value:?}");
        }

        for bad in ["a", "!!!!", "ab*c"] {
            let response = call(json!({"op": "decode_b64", "value": bad}));
            assert_eq!(response["ok"], false, "value={bad:?}");
            assert!(response["error"].is_string());
        }

        let lossy = call(json!({"op": "decode_b64", "value": "//4="}));
        assert_eq!(lossy["ok"], true);
        assert!(lossy["text"].as_str().unwrap().contains('\u{fffd}'));
    }

    #[test]
    fn html_unescape_handles_entities() {
        assert_eq!(
            html_unescape("a&amp;b &lt; &#45; &#x5F; &quot;x&quot; &divide; &times;"),
            "a&b < - _ \"x\" ÷ ×"
        );
        assert_eq!(html_unescape("&unknown; &amp"), "&unknown; &amp");
    }

    #[test]
    fn bypasser_gate_payload_with_ans_and_pow() {
        let html = r#"<form><input value="eyJhbnMiOiA0MiwgInBvdyI6ICJhYmMxMjMifQ.sig" name="ct" type="hidden"></form>"#;
        let response = call(json!({"op": "bypasser_gate", "html": html}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(response["ct"], "eyJhbnMiOiA0MiwgInBvdyI6ICJhYmMxMjMifQ.sig");
        assert_eq!(response["answer"], "42");
        assert_eq!(response["proof"], "38b29a05");
        assert_eq!(response["pow"], "abc123");
        assert_eq!(response["ans"], json!(42));
    }

    #[test]
    fn bypasser_gate_unescapes_ct_and_handles_numeric_string_ans() {
        let payload = b64url(r#"{"ans":" -7 "}"#);
        let html = format!(
            "<input name='ct' type='hidden' value='&#101;{}.sig&amp;x'><script>var s = \"xyz\";</script>",
            &payload[1..]
        );
        let response = call(json!({"op": "bypasser_gate", "html": html}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(response["ct"], format!("{payload}.sig&x"));
        assert_eq!(response["answer"], "-7");
        assert_eq!(response["ans"], json!(" -7 "));
        assert_eq!(response["pow"], "xyz");
        assert_eq!(response["proof"], "c4a1e8e0");
    }

    #[test]
    fn bypasser_gate_html_fallbacks() {
        let html = format!(
            r#"<input type="hidden" name="ct" value="{}.sig">
               <p class="foo math-q bar">What is 6 &divide; 3?</p>
               <script>var s = "xyz";</script>"#,
            b64url(r#"{"x":1}"#)
        );
        let response = call(json!({"op": "bypasser_gate", "html": html}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(response["answer"], "2");
        assert_eq!(response["proof"], "c4a1e8e0");
        assert_eq!(response["pow"], "xyz");
        assert!(response["ans"].is_null());
    }

    #[test]
    fn bypasser_gate_math_formats_decimals_and_products() {
        let html = format!(
            r#"<input type="hidden" name="ct" value="{}.sig">
               <div class="question math-q">Solve 7 / 2</div>
               <script>var s = "xyz";</script>"#,
            b64url(r#"{"x":1}"#)
        );
        let response = call(json!({"op": "bypasser_gate", "html": html}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(response["answer"], "3.5");

        let payload = b64url(r#"{"pow":"xyz"}"#);
        let html = format!(
            r#"<input name="ct" value="{payload}.sig" type="hidden">
               <span class="math-q">4 x 5</span>"#
        );
        let response = call(json!({"op": "bypasser_gate", "html": html}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(response["answer"], "20");
        assert_eq!(response["pow"], "xyz");
        assert_eq!(response["proof"], "c4a1e8e0");
    }

    #[test]
    fn bypasser_gate_errors_and_fallbacks() {
        let missing = call(json!({"op": "bypasser_gate", "html": "<form></form>"}));
        assert_eq!(missing["ok"], false);

        let html = format!(
            r#"<input type="hidden" name="ct" value="{}.sig"><p class="math-q">2 + 2</p>"#,
            b64url(r#"{"x":1}"#)
        );
        let missing_pow = call(json!({"op": "bypasser_gate", "html": html}));
        assert_eq!(missing_pow["ok"], false);

        let payload = b64url(r#"{"ans":42}"#);
        let html = format!(
            r#"<input type="hidden" name="ct" value="{payload}.sig"><p class="math-q">2 + 2</p>"#
        );
        let missing_proof = call(json!({"op": "bypasser_gate", "html": html}));
        assert_eq!(missing_proof["ok"], false);

        let html = format!(
            r#"<input type="hidden" name="ct" value="not-valid-base64.sig">
               <p class="math-q">2 + 2</p>
               <script>var s = "xyz";</script>"#
        );
        let response = call(json!({"op": "bypasser_gate", "html": html}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(response["answer"], "4");
        assert_eq!(response["pow"], "xyz");
        assert!(response["ans"].is_null());
    }

    #[test]
    fn bypasser_completion_decodes_payload() {
        let payload = b64url(r#"{"d":"https://t.me/channel"}"#);
        let url = format!("https://{BYPASSER_HOST}/c/{payload}.signature");
        let response = call(json!({"op": "bypasser_completion", "url": url}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(response["kind"], "decoded");
        assert_eq!(response["destination"], "https://t.me/channel");
        assert!(response["token"].is_null());

        let payload = b64url(r#"{"d":"https://telegram.me/bot?start=abc"}"#);
        let url = format!("https://{BYPASSER_HOST}/c/{payload}.sig/");
        let response = call(json!({"op": "bypasser_completion", "url": url}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(response["kind"], "decoded");
        assert_eq!(response["destination"], "https://telegram.me/bot?start=abc");
    }

    #[test]
    fn bypasser_completion_tokens_and_rejections() {
        let url = format!("https://{BYPASSER_HOST}/c/abc_DEF-123/");
        let response = call(json!({"op": "bypasser_completion", "url": url}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(response["kind"], "token");
        assert_eq!(response["token"], "abc_DEF-123");
        assert!(response["destination"].is_null());

        let wrong_host = "https://example.com/c/abc.sig";
        assert_eq!(
            call(json!({"op": "bypasser_completion", "url": wrong_host}))["ok"],
            false
        );

        let wrong_path = format!("https://{BYPASSER_HOST}/g/abc");
        assert_eq!(
            call(json!({"op": "bypasser_completion", "url": wrong_path}))["ok"],
            false
        );

        for destination in [
            "https://t.me/+badinvite",
            "https://files.catbox.moe/file.jpg",
            "https://example.com/not-telegram",
        ] {
            let payload = b64url(&json!({"d": destination}).to_string());
            let url = format!("https://{BYPASSER_HOST}/c/{payload}.sig");
            let response = call(json!({"op": "bypasser_completion", "url": url}));
            assert_eq!(response["ok"], false, "destination={destination}");
        }
    }

    #[test]
    fn normalize_telegram_repairs_malformed_payloads() {
        let clean = "https://t.me/TestBot?start=pt8ojq_Z2V0LTEyMzQ1_";
        let response = call(json!({"op": "normalize_telegram", "url": clean}));
        assert_eq!(response["ok"], true);
        assert_eq!(response["url"], clean);
        assert_eq!(response["start"], "pt8ojq_Z2V0LTEyMzQ1_");
        assert_eq!(response["changed"], false);

        let doubled = "https://t.me/TestBot?start=pt8ojq_pt8ojq_Z2V0LTEyMzQ1a_";
        let fixed = "https://t.me/TestBot?start=pt8ojq_Z2V0LTEyMzQ1_";
        let response = call(json!({"op": "normalize_telegram", "url": doubled}));
        assert_eq!(response["ok"], true);
        assert_eq!(response["url"], fixed);
        assert_eq!(response["start"], "pt8ojq_Z2V0LTEyMzQ1_");
        assert_eq!(response["changed"], true);

        let single = "https://telegram.me/TestBot?start=pt8ojq_Z2V0LTEyMzQ1a_";
        let fixed_single = "https://telegram.me/TestBot?start=pt8ojq_Z2V0LTEyMzQ1_";
        let response = call(json!({"op": "normalize_telegram", "url": single}));
        assert_eq!(response["ok"], true);
        assert_eq!(response["url"], fixed_single);
        assert_eq!(response["start"], "pt8ojq_Z2V0LTEyMzQ1_");
        assert_eq!(response["changed"], true);

        let legitimately_doubled = "https://t.me/TestBot?start=pt8ojq_pt8ojq_Z2V0LTEyMzQ1_";
        let response = call(json!({
            "op": "normalize_telegram",
            "url": legitimately_doubled
        }));
        assert_eq!(response["url"], legitimately_doubled);
        assert_eq!(response["start"], "pt8ojq_pt8ojq_Z2V0LTEyMzQ1_");
        assert_eq!(response["changed"], false);
    }

    #[test]
    fn normalize_telegram_preserves_unrepairable_and_nonmatching_urls() {
        let unrepairable = "https://t.me/TestBot?start=pt8ojq_bad_";
        let response = call(json!({"op": "normalize_telegram", "url": unrepairable}));
        assert_eq!(response["url"], unrepairable);
        assert_eq!(response["start"], "pt8ojq_bad_");
        assert_eq!(response["changed"], false);

        let extra_query = "https://t.me/TestBot?start=pt8ojq_Z2V0LTEyMzQ1_&other=1";
        let response = call(json!({"op": "normalize_telegram", "url": extra_query}));
        assert_eq!(response["url"], extra_query);
        assert_eq!(response["start"], "pt8ojq_Z2V0LTEyMzQ1_");
        assert_eq!(response["changed"], false);

        let other = "https://example.com/path?foo=1&start=hello%20world";
        let response = call(json!({"op": "normalize_telegram", "url": other}));
        assert_eq!(response["url"], other);
        assert_eq!(response["start"], "hello world");
        assert_eq!(response["changed"], false);

        let no_start = "https://t.me/TestBot";
        let response = call(json!({"op": "normalize_telegram", "url": no_start}));
        assert_eq!(response["url"], no_start);
        assert!(response["start"].is_null());
        assert_eq!(response["changed"], false);

        let uppercase = "HTTPS://T.ME/TestBot?start=PT8OJQ_Z2V0LTEyMzQ1_";
        let response = call(json!({"op": "normalize_telegram", "url": uppercase}));
        assert_eq!(response["url"], uppercase);
        assert_eq!(response["start"], "PT8OJQ_Z2V0LTEyMzQ1_");
        assert_eq!(response["changed"], false);
    }

    #[test]
    fn firstp_decodes_eduuniversty_payload() {
        let destination = "https://t.me/bot?start=abc";
        let encoded = b64url(destination);
        let html = format!(
            r#"<script>
                var firstp = {{
                    delay: 5,
                    url: "https://luresult.in/universitiestudy/?eduuniversty={encoded}"
                }};
            </script>"#
        );
        let response = call(json!({"op": "firstp_decode", "html": html}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(
            response["raw"],
            format!("https://luresult.in/universitiestudy/?eduuniversty={encoded}")
        );
        assert_eq!(response["destination"], destination);
    }

    #[test]
    fn firstp_unescapes_and_decodes_standard_padded_base64() {
        let destination = "https://t.me/bot?start=abc";
        let html = r#"<script>
            var firstp = {
                url: "https:\/\/luresult.in\/universitiestudy\/?a=1&amp;eduuniversty=aHR0cHM6Ly90Lm1lL2JvdD9zdGFydD1hYmM%3D"
            };
        </script>"#;
        let response = call(json!({"op": "firstp_decode", "html": html}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(
            response["raw"],
            "https://luresult.in/universitiestudy/?a=1&eduuniversty=aHR0cHM6Ly90Lm1lL2JvdD9zdGFydD1hYmM%3D"
        );
        assert_eq!(response["destination"], destination);
    }

    #[test]
    fn firstp_falls_back_to_raw_url_and_handles_assignment() {
        let html = r#"<script>firstp.url = "https://example.com/target";</script>"#;
        let response = call(json!({"op": "firstp_decode", "html": html}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(response["raw"], "https://example.com/target");
        assert_eq!(response["destination"], "https://example.com/target");

        let html = r#"var firstp = { url: "https://luresult.in/gate/?eduuniversty=%%%" };"#;
        let response = call(json!({"op": "firstp_decode", "html": html}));
        assert_eq!(response["ok"], true, "{}", response);
        assert_eq!(
            response["destination"],
            "https://luresult.in/gate/?eduuniversty=%%%"
        );

        let response = call(json!({"op": "firstp_decode", "html": "<html></html>"}));
        assert_eq!(response["ok"], false);
    }

    #[test]
    fn validate_destination_accepts_external_and_telegram_links() {
        for url in [
            "https://t.me/channel",
            "http://t.me/bot?start=abc",
            "https://telegram.me/bot?start=abc",
            "https://example.com/file",
            "http://example.org/path?x=1#frag",
            "https://notvplink.in/abc",
            "https://vplink.in.example.com/abc",
            "https://vplink.in.evil.test/code",
            "https://not-arolinks.com/open",
            "https://example.com/?next=https://vplink.in/abc",
        ] {
            let response = call(json!({"op": "validate_destination", "url": url}));
            assert_eq!(response["ok"], true, "url={url}");
            assert_eq!(response["valid"], true, "url={url}");
            assert!(response["reason"].as_str().is_some_and(|r| !r.is_empty()));
        }
    }

    #[test]
    fn validate_destination_rejects_disallowed_urls() {
        for url in [
            "",
            "ftp://example.com/file",
            "t.me/channel",
            "javascript:alert(1)",
            "https://",
            "https://t.me/+invite",
            "https://telegram.me/+invite",
            "https://files.catbox.moe/file.jpg",
            "https://arolinks.com/open",
            "https://www.arolinks.com/open",
            "https://freeshare.thankyoucloudflare.workers.dev/finish",
            "https://vplink.in/code",
            "https://sub.vplink.in/code",
            "https://remso.xyz/open",
            "https://a.remso.xyz/open",
            "https://bypasser.culturedalliance.workers.dev/any/path",
            "https://url.shortners.workers.dev/code",
        ] {
            let response = call(json!({"op": "validate_destination", "url": url}));
            assert_eq!(response["ok"], true, "url={url}");
            assert_eq!(response["valid"], false, "url={url}");
            assert!(
                response["reason"].as_str().is_some_and(|r| !r.is_empty()),
                "url={url}"
            );
        }
    }
}
