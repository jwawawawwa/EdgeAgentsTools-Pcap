//! NDJSON progress reporting written strictly to stderr.

use std::io::{self, Write};
use std::time::Instant;

use crate::json::write_escaped_str;

pub struct ProgressReporter {
    started: Instant,
    enabled: bool,
}

pub fn format_progress_line(stage: &str, percent: u8, elapsed_ms: u64, message: &str) -> String {
    let mut line = String::with_capacity(128);
    line.push_str("{\"type\":\"progress\",\"stage\":");
    write_escaped_str(&mut line, stage);
    line.push_str(",\"percent\":");
    line.push_str(&percent.min(100).to_string());
    line.push_str(",\"elapsedMs\":");
    line.push_str(&elapsed_ms.to_string());
    line.push_str(",\"message\":");
    write_escaped_str(&mut line, message);
    line.push_str("}\n");
    line
}

impl ProgressReporter {
    pub fn new(enabled: bool) -> Self {
        Self {
            started: Instant::now(),
            enabled,
        }
    }

    pub fn emit(&self, stage: &str, percent: u8, message: &str) {
        if !self.enabled {
            return;
        }
        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        let line = format_progress_line(stage, percent, elapsed_ms, message);
        let stderr = io::stderr();
        let mut lock = stderr.lock();
        let _ = lock.write_all(line.as_bytes());
        let _ = lock.flush();
    }
}
