//! Minimal AI-First cli-json entrypoint for edgetools-pcap-rs.

use std::env;
use std::io::{self, Read};
use std::process;

use edgetools_pcap_rs::engine::{build_rejected_envelope, dispatch};
use edgetools_pcap_rs::json::JsonValue;
use edgetools_pcap_rs::request::parse_request_json;
use edgetools_pcap_rs::{TOOL_ID, TOOL_VERSION};

fn print_usage() {
    eprintln!(
        "{} v{} (headless cli-json stdin engine for EdgeAgentsTools)\n\
         Usage:\n\
         \x20 echo '{{\"action\":\"triage\",\"input_file\":\"sample.pcap\"}}' | {}\n\
         Flags:\n\
         \x20 --pretty    Pretty-print stdout JSON\n\
         \x20 -h, --help  Show help\n\
         \x20 -V, --version Show version",
        TOOL_ID, TOOL_VERSION, TOOL_ID
    );
}

fn print_json(v: &JsonValue, pretty: bool) {
    if pretty {
        println!("{}", v.to_pretty_string());
    } else {
        println!("{}", v.to_compact_string());
    }
}

fn main() {
    let mut pretty = false;
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            "-V" | "--version" => {
                println!("{} {}", TOOL_ID, TOOL_VERSION);
                process::exit(0);
            }
            "--pretty" => pretty = true,
            other => {
                eprintln!("error: unknown argument '{}'", other);
                process::exit(2);
            }
        }
    }

    let mut stdin_buf = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut stdin_buf) {
        eprintln!("error: failed reading stdin: {}", e);
        process::exit(2);
    }

    let has_input_env = env::var("EDGETOOLS_INPUT_DIR")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let json_input = if stdin_buf.trim().is_empty() {
        if !has_input_env {
            print_usage();
            process::exit(2);
        }
        "{}"
    } else {
        stdin_buf.as_str()
    };

    let mut req = match parse_request_json(json_input) {
        Ok(r) => r,
        Err(msg) => {
            let env = build_rejected_envelope(None, "INVALID_REQUEST", &msg);
            print_json(&env, pretty);
            process::exit(3);
        }
    };
    req.pretty = pretty;

    match dispatch(&req) {
        Ok(ok) => {
            print_json(&ok, pretty);
            process::exit(0);
        }
        Err(rej) => {
            print_json(&rej, pretty);
            process::exit(3);
        }
    }
}
