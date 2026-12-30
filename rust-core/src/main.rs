use std::io::{self, BufRead, Write};

use rust_core::handle_line;
use serde_json::json;

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = io::BufWriter::new(stdout.lock());
    let mut line = Vec::new();

    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }

        let trimmed = trim_line_end(&line);
        if trimmed.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }

        let response = match std::str::from_utf8(trimmed) {
            Ok(text) => handle_line(text),
            Err(_) => json!({"ok": false, "error": "request is not valid UTF-8"}),
        };

        if writeln!(writer, "{response}").is_err() || writer.flush().is_err() {
            break;
        }
    }
}

fn trim_line_end(mut bytes: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b'\n' || last == b'\r' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}
