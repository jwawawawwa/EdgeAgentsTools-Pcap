//! Dual-mode entrypoint for edgetools-pcap-ctf-rs:
//! 1. No args (or `--stdin`): strict EdgeAgentsTools `cli-json` stdin mode (<= 16 KiB compact JSON, NDJSON stderr, exit 0/2/3).
//! 2. CLI args: high-ergonomics CTFer CLI (`tool a.pcap`, shortcuts `usb`/`mouse`/`sqli`/`webshell`/`dns`/`icmp`/`flags`, `all -o out/`).

use std::env;
use std::io::{self, Read};
use std::path::Path;
use std::process;

use edgetools_pcap_ctf_rs::cli_render::{
    render_carve, render_decode, render_hunt, render_stream, render_triage,
};
use edgetools_pcap_ctf_rs::engine::{
    analyze_file, build_carve_json, build_decode_json, build_hunt_json, build_rejected_envelope,
    build_triage_json, dispatch_json, export_all_bundle, export_web_bundle,
};
use edgetools_pcap_ctf_rs::json::JsonValue;
use edgetools_pcap_ctf_rs::request::{
    parse_decode_kind, parse_hunt_kind, parse_request_json, ActionKind, ActionRequest, DecodeKind,
    HuntKind,
};
use edgetools_pcap_ctf_rs::usb::{render_mouse_csv, render_mouse_svg};
use edgetools_pcap_ctf_rs::{TOOL_ID, TOOL_VERSION};

fn print_usage() {
    eprintln!(
        "{} v{} (dual-mode CTFer PCAP analyzer & EdgeAgentsTools cli-json)\n\n\
         CTFer Quick Usage:\n\
         \x20 {} <file.pcap|pcapng>                 Instant CTF triage report\n\
         \x20 {} all <file> [-o out/]              Full scan + export carved files, mouse SVG/CSV, report.json\n\
         \x20 {} hunt [all|flags|creds|uploads|sqli|webshell|dns_exfil|icmp_covert|header_covert|timing|strings] <file>\n\
         \x20 {} decode <usb_keyboard|usb_mouse|http|dns|icmp|ftp_smtp|payload_chain> <file>\n\
         \x20 {} stream <tcp:0|udp:0> <file>\n\
         \x20 {} carve <file> [-o out/]\n\n\
         Shortcuts:\n\
         \x20 flags | creds | uploads | sqli | webshell | dns | icmp | timing | usb | mouse | http | ftp\n\n\
         Options:\n\
         \x20 --json            Emit JSON output in CLI mode\n\
         \x20 --pretty          Pretty-print JSON output\n\
         \x20 --no-color        Disable ANSI colors\n\
         \x20 --key <pass>      Custom Behinder/Godzilla webshell key/password\n\
         \x20 --flag <prefix>   Custom flag prefix (e.g. MYCTF)\n\
         \x20 -o, --output-dir  Output directory for carve / mouse / all\n\
         \x20 --invert-y        Flip Y axis when rendering mouse SVG\n\
         \x20 --stdin           Force EdgeTools cli-json stdin mode\n\
         \x20 -h, --help        Show help\n\
         \x20 -V, --version     Show version",
        TOOL_ID, TOOL_VERSION, TOOL_ID, TOOL_ID, TOOL_ID, TOOL_ID, TOOL_ID, TOOL_ID
    );
}

fn print_json(v: &JsonValue, pretty: bool) {
    if pretty {
        println!("{}", v.to_pretty_string());
    } else {
        println!("{}", v.to_compact_string());
    }
}

fn run_stdin_mode(pretty: bool) {
    let mut buf = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut buf) {
        eprintln!("error: failed reading stdin: {}", e);
        process::exit(2);
    }
    let has_env = env::var("EDGETOOLS_INPUT_DIR")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let json_in = if buf.trim().is_empty() {
        if !has_env {
            print_usage();
            process::exit(2);
        }
        "{}"
    } else {
        buf.as_str()
    };

    let mut req = match parse_request_json(json_in) {
        Ok(r) => r,
        Err(msg) => {
            print_json(&build_rejected_envelope(None, "INVALID_REQUEST", &msg), pretty);
            process::exit(3);
        }
    };
    req.pretty = pretty;

    match dispatch_json(&req) {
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

fn main() {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() {
        run_stdin_mode(false);
        return;
    }

    let mut force_stdin = false;
    let mut json_out = false;
    let mut pretty = false;
    let mut color = true;
    let mut is_all = false;
    let mut web_bundle = false;
    let mut req = ActionRequest::default();
    req.emit_progress = false;
    let mut positional = Vec::new();

    let mut i = 0usize;
    while i < raw_args.len() {
        let a = &raw_args[i];
        match a.as_str() {
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            "-V" | "--version" => {
                println!("{} {}", TOOL_ID, TOOL_VERSION);
                process::exit(0);
            }
            "--stdin" => force_stdin = true,
            "--json" => json_out = true,
            "--pretty" => {
                pretty = true;
                json_out = true;
            }
            "--no-color" => color = false,
            "--invert-y" => req.invert_y = true,
            "--web-bundle" => web_bundle = true,
            "--key" | "--pass" => {
                i += 1;
                req.key = Some(raw_args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("error: {} requires a value", a);
                    process::exit(2);
                }));
            }
            "--flag" => {
                i += 1;
                req.flag_pattern = Some(raw_args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("error: --flag requires a value");
                    process::exit(2);
                }));
            }
            "-o" | "--output-dir" => {
                i += 1;
                req.output_dir = Some(raw_args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("error: {} requires a path", a);
                    process::exit(2);
                }));
                req.export = true;
            }
            "--limit" => {
                i += 1;
                let s = raw_args.get(i).map(|s| s.as_str()).unwrap_or("");
                req.limit = s.parse::<usize>().unwrap_or(50).clamp(1, 200);
            }
            "--offset" => {
                i += 1;
                let s = raw_args.get(i).map(|s| s.as_str()).unwrap_or("");
                req.offset = s.parse::<usize>().unwrap_or(0);
            }
            "--length" => {
                i += 1;
                let s = raw_args.get(i).map(|s| s.as_str()).unwrap_or("");
                req.length = s.parse::<usize>().unwrap_or(1024).clamp(16, 4096);
            }
            other if other.starts_with('-') => {
                eprintln!("error: unknown flag '{}'", other);
                process::exit(2);
            }
            pos => positional.push(pos.to_string()),
        }
        i += 1;
    }

    if force_stdin || (positional.is_empty() && pretty) {
        run_stdin_mode(pretty);
        return;
    }

    if positional.is_empty() {
        print_usage();
        process::exit(2);
    }

    // Parse command / shortcut / bare filename
    let cmd = positional[0].to_ascii_lowercase();
    match cmd.as_str() {
        "triage" => {
            req.action = ActionKind::Triage;
            req.input_file = positional.get(1).cloned();
        }
        "all" => {
            is_all = true;
            req.action = ActionKind::Triage;
            req.input_file = positional.get(1).cloned();
        }
        "hunt" => {
            req.action = ActionKind::Hunt;
            if positional.len() >= 3 {
                req.hunt_kind = parse_hunt_kind(&positional[1]).unwrap_or_else(|m| {
                    eprintln!("error: {}", m);
                    process::exit(2);
                });
                req.input_file = Some(positional[2].clone());
            } else {
                req.hunt_kind = HuntKind::All;
                req.input_file = positional.get(1).cloned();
            }
        }
        "decode" => {
            req.action = ActionKind::Decode;
            if positional.len() < 3 {
                eprintln!("error: usage: decode <kind> <file>");
                process::exit(2);
            }
            req.decode_kind = parse_decode_kind(&positional[1]).unwrap_or_else(|m| {
                eprintln!("error: {}", m);
                process::exit(2);
            });
            req.input_file = Some(positional[2].clone());
        }
        "stream" => {
            req.action = ActionKind::Stream;
            if positional.len() >= 3 {
                req.stream_id = Some(positional[1].clone());
                req.input_file = Some(positional[2].clone());
            } else {
                req.input_file = positional.get(1).cloned();
            }
        }
        "carve" => {
            req.action = ActionKind::Carve;
            req.input_file = positional.get(1).cloned();
        }
        // Ergonomic CTFer shortcuts
        "flags" | "creds" | "uploads" | "sqli" | "webshell" | "timing" => {
            req.action = ActionKind::Hunt;
            req.hunt_kind = parse_hunt_kind(&cmd).unwrap();
            req.input_file = positional.get(1).cloned();
        }
        "usb" | "mouse" | "http" | "dns" | "icmp" | "ftp" => {
            req.action = ActionKind::Decode;
            req.decode_kind = match cmd.as_str() {
                "usb" => DecodeKind::UsbKeyboard,
                "mouse" => DecodeKind::UsbMouse,
                "http" => DecodeKind::Http,
                "dns" => DecodeKind::Dns,
                "icmp" => DecodeKind::Icmp,
                "ftp" => DecodeKind::FtpSmtp,
                _ => DecodeKind::PayloadChain,
            };
            req.input_file = positional.get(1).cloned();
        }
        _ => {
            // Bare filename => instant triage!
            req.action = ActionKind::Triage;
            req.input_file = Some(positional[0].clone());
        }
    }

    if json_out && !is_all {
        match dispatch_json(&req) {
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

    let analysis = match analyze_file(&req) {
        Ok(a) => a,
        Err((code, msg)) => {
            if json_out {
                print_json(&build_rejected_envelope(Some(req.action.as_str()), code, &msg), pretty);
            } else {
                eprintln!("[{}] {}", code, msg);
            }
            process::exit(3);
        }
    };

    if is_all {
        if web_bundle {
            let od = match req.output_dir.as_deref() {
                Some(d) => Path::new(d),
                None => {
                    eprintln!("[OUTPUT_ERROR] --web-bundle requires -o <dir>");
                    process::exit(2);
                }
            };
            match export_web_bundle(&analysis, &req, od) {
                Ok((_, saved)) => {
                    let obj = JsonValue::obj(vec![
                        ("ok", JsonValue::Bool(true)),
                        ("bundle", JsonValue::str_val("web_bundle.json")),
                        ("exported", JsonValue::Array(saved.iter().map(JsonValue::str_val).collect())),
                    ]);
                    print_json(&obj, false);
                    process::exit(0);
                }
                Err(e) => {
                    eprintln!("[OUTPUT_ERROR] {}", e);
                    process::exit(3);
                }
            }
        }
        let mut saved = Vec::new();
        if let Some(ref od) = req.output_dir {
            match export_all_bundle(&analysis, Path::new(od), req.invert_y) {
                Ok(s) => saved = s,
                Err(e) => {
                    eprintln!("[OUTPUT_ERROR] {}", e);
                    process::exit(3);
                }
            }
        }
        if json_out {
            let obj = JsonValue::obj(vec![
                ("triage", build_triage_json(&analysis)),
                ("hunt", build_hunt_json(&analysis, &req)),
                ("exported", JsonValue::Array(saved.iter().map(JsonValue::str_val).collect())),
            ]);
            print_json(&obj, pretty);
        } else {
            print!("{}", render_triage(&analysis, color));
            print!("\n{}", render_hunt(&analysis, &req, color));
            if !analysis.usb.keyboards.is_empty() {
                let mut r = req.clone();
                r.decode_kind = DecodeKind::UsbKeyboard;
                print!("\n{}", render_decode(&analysis, &r, &[], color));
            }
            if !analysis.usb.mice.is_empty() {
                let mut r = req.clone();
                r.decode_kind = DecodeKind::UsbMouse;
                print!("\n{}", render_decode(&analysis, &r, &saved, color));
            }
            print!("\n{}", render_carve(&analysis, &saved, color));
        }
        process::exit(0);
    }

    match req.action {
        ActionKind::Triage => print!("{}", render_triage(&analysis, color)),
        ActionKind::Hunt => print!("{}", render_hunt(&analysis, &req, color)),
        ActionKind::Decode => {
            let mut saved = Vec::new();
            if req.decode_kind == DecodeKind::UsbMouse && req.output_dir.is_some() {
                let od = Path::new(req.output_dir.as_ref().unwrap());
                let _ = std::fs::create_dir_all(od);
                for (idx, m) in analysis.usb.mice.iter().enumerate() {
                    let sn = format!("mouse_{:02}.svg", idx + 1);
                    let cn = format!("mouse_{:02}.csv", idx + 1);
                    let _ = std::fs::write(od.join(&sn), render_mouse_svg(m, req.invert_y));
                    let _ = std::fs::write(od.join(&cn), render_mouse_csv(m));
                    saved.push(sn);
                    saved.push(cn);
                }
            }
            if json_out {
                let (v, _) = build_decode_json(&analysis, &req, req.output_dir.as_deref().map(Path::new)).unwrap();
                print_json(&v, pretty);
            } else {
                print!("{}", render_decode(&analysis, &req, &saved, color));
            }
        }
        ActionKind::Stream => print!("{}", render_stream(&analysis, req.stream_id.as_deref(), color)),
        ActionKind::Carve => {
            let mut saved = Vec::new();
            if let Some(ref od) = req.output_dir {
                let p = Path::new(od);
                if let Err(e) = std::fs::create_dir_all(p) {
                    eprintln!("[OUTPUT_ERROR] {}", e);
                    process::exit(3);
                }
                for obj in &analysis.carved {
                    if std::fs::write(p.join(&obj.suggested_name), &obj.data).is_ok() {
                        saved.push(obj.suggested_name.clone());
                    }
                }
            }
            if json_out {
                let (v, _) = build_carve_json(&analysis, &req, req.output_dir.as_deref().map(Path::new)).unwrap();
                print_json(&v, pretty);
            } else {
                print!("{}", render_carve(&analysis, &saved, color));
            }
        }
    }
    process::exit(0);
}
