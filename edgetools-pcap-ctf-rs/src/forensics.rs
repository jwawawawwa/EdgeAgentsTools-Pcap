//! Deep forensic & blue-team analyzers (zero-dependency pure Rust):
//! - Java bytecode (`.class` 0xCAFEBABE) static analyzer & constant-pool extractor
//! - Java serialization (`0xAC 0xED 0x00 0x05`) inspector & nested `.class` scanner
//! - Apache Shiro `rememberMe` probe/key-hit tracker & AES-128-CBC/GCM default-key decryptor
//! - Suspicious / non-standard HTTP header detector (echo probes, Base64 commands, param headers)
//! - Delimited HTTP response frame decoder (`$$$<b64>$$$`, `->|...|<-`)
//! - Base64-encoded binary payload extractor (`yv66vg`, `rO0AB`, `H4sI`, `UEsDB`, `iVBOR`, `TVqQ`)
//! - Attack-chain timeline synthesizer & host/endpoint profiler.

use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::{
    aes128_cbc_decrypt, aes128_gcm_decrypt, base64_decode, printable_ratio, sha256_hex, url_decode,
};
use crate::http::{find_subslice, HttpAnalysis, HttpTxn};
use crate::net::NetworkAnalysis;

pub const SHIRO_DEFAULT_KEYS: &[&str] = &[
    "kPH+bIxk5D2deZiIxcaaaA==",
    "4AvVhmFLUs0KTA3Kprsdag==",
    "Z3VucwAAAAAAAAAAAAAAAA==",
    "fCq+/xW488hMTCD+cmJ3aQ==",
    "2AvVhdsgUs0FSA3SDFAdag==",
    "3AvVhmFLUs0KTA3Kprsdag==",
    "5aaC5qKm5oqA5pyvAAAAAA==",
    "6ZmI6I2j5Y+R5aSn5ZOlAA==",
    "cmVtZW1iZXJNZQAAAAAAAA==",
    "wGiHplamyXlVB11UXWol8g==",
    "WuB+y2gcHRnY2Lg9+Aqmqg==",
    "U3ByaW5nQmxhZGUAAAAAAA==",
    "ZUdsaGJuSmxibVI2ZHc9PQ==",
    "MTIzNDU2Nzg5MGFiY2RlZg==",
    "c2hpcm9fYmF0aXMzMgAAAA==",
    "a3dvbmcAAAAAAAAAAAAAAA==",
    "bWljcm9zAAAAAAAAAAAAAA==",
    "bXRvbnMAAAAAAAAAAAAAAA==",
    "aU1pcmFjbGVpTWlyYWNsZQ==",
    "3JvYhmBLUs0ETA5Kprsdag==",
    "r0e3c16IdVkouZgk1TKVMg==",
    "1AvVhdsgUs0FSA3SDFAdag==",
    "0AvVhmFLUs0KTA3Kprsdag==",
    "5AvVhmFLUs0KTA3Kprsdag==",
    "6AvVhmFLUs0KTA3Kprsdag==",
    "7AvVhmFLUs0KTA3Kprsdag==",
    "8AvVhmFLUs0KTA3Kprsdag==",
    "9AvVhmFLUs0KTA3Kprsdag==",
    "8BvVhmFLUs0KTA3Kprsdag==",
    "1QWLxg+NYmxraMoxAXu/Iw==",
    "25BsmdYwjnfcWmnhAciDDg==",
    "6NfXkC7YVCV5DASIrEm1Rg==",
    "OUHYQzxQ/W9e/UjiAGu6rg==",
    "bWluZS1hc3NldC1rZXk6QQ==",
    "f/SY5TIve5WWzT4aQlABJA==",
    "GAevYnznvgNCURavBhCr1w==",
    "L7RioUULEFhRyxM7a2R/Yg==",
    "YystomripSqlzuUTIJfSMQ==",
    "zSyK5Kp6PZAAjlT+eeNMlg==",
    "2cVTIWEsaGjgpup/cat9hg==",
    "3qDVdLawoIr1xFd6ietnwg==",
    "4BvVhmFLUs0KTA3Kprsdag==",
    "AF05JAuyuEB1ouJQ9Y9Phg==",
    "Jt3C93kMR9D5e8QzwfsiMw==",
    "MPdCMt92HQ3xLEaG8aE7wA==",
    "O4pdf+7e+mZe8NyxMTPJmQ==",
    "QDFCnfkLZZHHEBED5C6d2w==",
    "Ymx1ZXdoYWxlAAAAAAAAAA==",
    "fdCEiK97XQ6zPASJhrFLHg==",
    "mIccZhQt6oHrziCh0S74lg==",
    "s0KTA3mFLUprK4AvVhsdag==",
    "5RC7uBZLkByfFfJm22q/Zw==",
    "eXNmAAAAAAAAAAAAAAAAAA==",
    "LEGENDKEY1234567890123==",
    "ZWvohmPdUsAWT3=KpPqda",
    "WkhBTkdTSEFOR1pJTkdURQ==",
    "bXdrLmF1dGguY29tAAAAAA==",
    "Y2xpZW50AAAAAAAAAAAAAA==",
    "c2hpcm8AAAAAAAAAAAAAAA==",
    "YWJjZGVmZ2hpamtsbW5vcA==",
    "MTIzNDU2NzgxMjM0NTY3OA==",
    "a2V5AAAAAAAAAAAAAAAAAA==",
    "cGFzc3dvcmQAAAAAAAAAAA==",
];

const STANDARD_HTTP_HEADERS: &[&str] = &[
    "accept",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "authorization",
    "cache-control",
    "connection",
    "content-disposition",
    "content-encoding",
    "content-length",
    "content-type",
    "cookie",
    "dnt",
    "expect",
    "forwarded",
    "from",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "origin",
    "pragma",
    "proxy-authorization",
    "range",
    "referer",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "upgrade-insecure-requests",
    "user-agent",
    "via",
    "warning",
    "x-csrf-token",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "x-requested-with",
];

const PARAM_HEADERS: &[&str] = &[
    "p", "path", "cmd", "pass", "pwd", "password", "key", "exec", "action", "c", "shell", "arg",
    "args", "token", "techo", "echo", "file", "dir", "url", "code", "eval", "method",
];

const RISKY_JAVA_TOKENS: &[&str] = &[
    "ClassLoader",
    "URLClassLoader",
    "Filter",
    "FilterMap",
    "FilterRegistration",
    "StandardContext",
    "ApplicationContext",
    "Servlet",
    "Valve",
    "Listener",
    "Cipher",
    "SecretKeySpec",
    "Runtime",
    "ProcessBuilder",
    "ScriptEngine",
    "reflect/Method",
    "reflect/Field",
    "TemplatesImpl",
    "Translet",
];

const GADGET_TOKENS: &[&str] = &[
    "TemplatesImpl",
    "CommonsBeanutils",
    "CommonsCollections",
    "BeanComparator",
    "PriorityQueue",
    "AnnotationInvocationHandler",
    "BadAttributeValueExpException",
    "InvokerTransformer",
    "ChainedTransformer",
    "ConstantTransformer",
    "URLDNS",
    "SimplePrincipalCollection",
    "ClassLoader",
    "SignedObject",
    "JdbcRowSetImpl",
    "HashMap",
    "XString",
    "ToStringBean",
    "ObjectBean",
    "HotSwappableTargetSource",
    "BadAttributeValue",
    "LazyMap",
    "TiedMapEntry",
    "TransformingComparator",
];

#[derive(Debug, Clone)]
pub struct JavaClassReport {
    pub version: String,
    pub this_class: String,
    pub super_class: String,
    pub interfaces: Vec<String>,
    pub fields: Vec<String>,
    pub methods: Vec<String>,
    pub string_literals: Vec<String>,
    pub class_refs: Vec<String>,
    pub risky_apis: Vec<String>,
    pub extracted_keys: Vec<String>,
    pub extracted_paths: Vec<String>,
    pub markers: Vec<String>,
    pub classification: String,
    pub byte_len: usize,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct JavaSerializedReport {
    pub byte_len: usize,
    pub sha256: String,
    pub strings: Vec<String>,
    pub class_names: Vec<String>,
    pub gadgets: Vec<String>,
    pub nested_classes: Vec<JavaClassReport>,
}

#[derive(Debug, Clone)]
pub struct ShiroKeyHit {
    pub stream_id: String,
    pub txn_id: String,
    pub method: String,
    pub path: String,
    pub cookie_len: usize,
    pub status: u16,
    pub has_delete_me: bool,
}

#[derive(Debug, Clone)]
pub struct ShiroDecryptedPayload {
    pub stream_id: String,
    pub txn_id: String,
    pub method: String,
    pub path: String,
    pub key_b64: String,
    pub cipher_mode: String,
    pub plaintext_len: usize,
    pub format: String,
    pub serialized: Option<JavaSerializedReport>,
    pub raw_data: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct ShiroSummary {
    pub total_requests: usize,
    pub delete_me_responses: usize,
    pub distinct_cookies: usize,
    pub probe_count: usize,
    pub failed_keys_tried: Vec<String>,
    pub key_hit_txns: Vec<ShiroKeyHit>,
    pub oversized_txns: Vec<ShiroKeyHit>,
    pub matched_key: Option<String>,
    pub matched_mode: Option<String>,
    pub decrypted: Vec<ShiroDecryptedPayload>,
    pub first_ts_ns: u64,
    pub last_ts_ns: u64,
}

#[derive(Debug, Clone)]
pub struct SuspiciousHeaderHit {
    pub stream_id: String,
    pub txn_id: String,
    pub direction: String,
    pub name: String,
    pub value: String,
    pub decoded_value: Option<String>,
    pub kind: String,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct DecodedFrameHit {
    pub stream_id: String,
    pub txn_id: String,
    pub source: String,
    pub kind: String,
    pub preview: String,
    pub decoded: String,
    pub raw_len: usize,
}

#[derive(Debug, Clone)]
pub struct ExtractedBinaryArtifact {
    pub id: String,
    pub source: String,
    pub stream_id: String,
    pub txn_id: String,
    pub param_name: String,
    pub suggested_name: String,
    pub format: String,
    pub ext: String,
    pub data: Vec<u8>,
    pub sha256: String,
    pub java_class: Option<JavaClassReport>,
    pub java_ser: Option<JavaSerializedReport>,
}

#[derive(Debug, Clone)]
pub struct TimelineEvent {
    pub ts_ns: u64,
    pub severity: String,
    pub stage: String,
    pub title: String,
    pub detail: String,
    pub stream_id: String,
    pub txn_id: String,
}

#[derive(Debug, Clone)]
pub struct HostProfile {
    pub ip: String,
    pub role: String,
    pub packets: usize,
    pub bytes: u64,
    pub peers: Vec<String>,
    pub http_txns: usize,
    pub user_agents: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ForensicsReport {
    pub shiro: ShiroSummary,
    pub java_classes: Vec<JavaClassReport>,
    pub java_serialized: Vec<JavaSerializedReport>,
    pub suspicious_headers: Vec<SuspiciousHeaderHit>,
    pub decoded_frames: Vec<DecodedFrameHit>,
    pub artifacts: Vec<ExtractedBinaryArtifact>,
    pub timeline: Vec<TimelineEvent>,
    pub host_profiles: Vec<HostProfile>,
    pub txn_tags: BTreeMap<String, (String, bool)>,
}

// ---------------- Java Bytecode (.class) Parser ----------------

#[inline]
fn read_u16_be(data: &[u8], pos: usize) -> Option<u16> {
    if pos + 2 > data.len() {
        return None;
    }
    Some(u16::from_be_bytes([data[pos], data[pos + 1]]))
}

#[inline]
fn read_u32_be(data: &[u8], pos: usize) -> Option<u32> {
    if pos + 4 > data.len() {
        return None;
    }
    Some(u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]))
}

#[derive(Clone)]
enum CpEntry {
    Utf8(String),
    Class(u16),
    StringRef(u16),
    Other,
}

pub fn is_valid_java_class_header(data: &[u8]) -> bool {
    if data.len() < 16 || data[0..4] != [0xca, 0xfe, 0xba, 0xbe] {
        return false;
    }
    let major = u16::from_be_bytes([data[6], data[7]]);
    let cp_count = u16::from_be_bytes([data[8], data[9]]);
    (45..=72).contains(&major) && cp_count >= 2 && cp_count < 60_000
}

fn parse_java_class_inner(data: &[u8]) -> Option<(JavaClassReport, usize)> {
    if !is_valid_java_class_header(data) {
        return None;
    }
    let minor = read_u16_be(data, 4)?;
    let major = read_u16_be(data, 6)?;
    let cp_count = read_u16_be(data, 8)? as usize;

    let mut pos = 10usize;
    let mut cp: Vec<Option<CpEntry>> = vec![None; cp_count];
    let mut i = 1usize;
    while i < cp_count {
        let tag = *data.get(pos)?;
        pos += 1;
        match tag {
            1 => {
                let ln = read_u16_be(data, pos)? as usize;
                pos += 2;
                if pos + ln > data.len() {
                    return None;
                }
                let s = String::from_utf8_lossy(&data[pos..pos + ln]).to_string();
                pos += ln;
                cp[i] = Some(CpEntry::Utf8(s));
            }
            3 | 4 => {
                pos = pos.checked_add(4)?;
                cp[i] = Some(CpEntry::Other);
            }
            5 | 6 => {
                pos = pos.checked_add(8)?;
                cp[i] = Some(CpEntry::Other);
                i += 1; // Long & Double occupy two constant pool slots
            }
            7 => {
                let idx = read_u16_be(data, pos)?;
                pos += 2;
                cp[i] = Some(CpEntry::Class(idx));
            }
            8 => {
                let idx = read_u16_be(data, pos)?;
                pos += 2;
                cp[i] = Some(CpEntry::StringRef(idx));
            }
            9 | 10 | 11 | 12 | 17 | 18 => {
                pos = pos.checked_add(4)?;
                cp[i] = Some(CpEntry::Other);
            }
            15 => {
                pos = pos.checked_add(3)?;
                cp[i] = Some(CpEntry::Other);
            }
            16 | 19 | 20 => {
                pos = pos.checked_add(2)?;
                cp[i] = Some(CpEntry::Other);
            }
            _ => return None,
        }
        if pos > data.len() {
            return None;
        }
        i += 1;
    }

    let utf8_at = |idx: u16| -> String {
        match cp.get(idx as usize).and_then(|o| o.as_ref()) {
            Some(CpEntry::Utf8(s)) => s.clone(),
            _ => format!("#{}", idx),
        }
    };
    let class_at = |idx: u16| -> String {
        if idx == 0 {
            return String::new();
        }
        match cp.get(idx as usize).and_then(|o| o.as_ref()) {
            Some(CpEntry::Class(ni)) => utf8_at(*ni),
            _ => format!("#{}", idx),
        }
    };

    let _access = read_u16_be(data, pos)?;
    let this_idx = read_u16_be(data, pos + 2)?;
    let super_idx = read_u16_be(data, pos + 4)?;
    let if_count = read_u16_be(data, pos + 6)? as usize;
    pos += 8;
    let mut interfaces = Vec::with_capacity(if_count.min(64));
    for _ in 0..if_count {
        let iface = read_u16_be(data, pos)?;
        pos += 2;
        if interfaces.len() < 64 {
            interfaces.push(class_at(iface));
        }
    }

    let field_count = read_u16_be(data, pos)? as usize;
    pos += 2;
    let mut fields = Vec::new();
    for _ in 0..field_count {
        let _fa = read_u16_be(data, pos)?;
        let fn_idx = read_u16_be(data, pos + 2)?;
        let fd_idx = read_u16_be(data, pos + 4)?;
        let attr_cnt = read_u16_be(data, pos + 6)? as usize;
        pos += 8;
        if fields.len() < 128 {
            fields.push(format!("{}:{}", utf8_at(fn_idx), utf8_at(fd_idx)));
        }
        for _ in 0..attr_cnt {
            let _an = read_u16_be(data, pos)?;
            let al = read_u32_be(data, pos + 2)? as usize;
            pos = pos.checked_add(6)?.checked_add(al)?;
            if pos > data.len() {
                return None;
            }
        }
    }

    let method_count = read_u16_be(data, pos)? as usize;
    pos += 2;
    let mut methods = Vec::new();
    for _ in 0..method_count {
        let _ma = read_u16_be(data, pos)?;
        let mn_idx = read_u16_be(data, pos + 2)?;
        let md_idx = read_u16_be(data, pos + 4)?;
        let attr_cnt = read_u16_be(data, pos + 6)? as usize;
        pos += 8;
        if methods.len() < 128 {
            methods.push(format!("{}{}", utf8_at(mn_idx), utf8_at(md_idx)));
        }
        for _ in 0..attr_cnt {
            let _an = read_u16_be(data, pos)?;
            let al = read_u32_be(data, pos + 2)? as usize;
            pos = pos.checked_add(6)?.checked_add(al)?;
            if pos > data.len() {
                return None;
            }
        }
    }

    let class_attr_cnt = read_u16_be(data, pos)? as usize;
    pos += 2;
    for _ in 0..class_attr_cnt {
        let _an = read_u16_be(data, pos)?;
        let al = read_u32_be(data, pos + 2)? as usize;
        pos = pos.checked_add(6)?.checked_add(al)?;
        if pos > data.len() {
            return None;
        }
    }

    let this_class = class_at(this_idx);
    let super_class = class_at(super_idx);

    let mut string_literals = Vec::new();
    let mut seen_str = BTreeSet::new();
    let mut class_ref_set = BTreeSet::new();
    for entry in cp.iter().flatten() {
        match entry {
            CpEntry::StringRef(si) => {
                let s = utf8_at(*si);
                if !s.is_empty() && seen_str.insert(s.clone()) && string_literals.len() < 150 {
                    string_literals.push(s);
                }
            }
            CpEntry::Class(ni) => {
                let c = utf8_at(*ni);
                if !c.is_empty() && class_ref_set.len() < 200 {
                    class_ref_set.insert(c);
                }
            }
            _ => {}
        }
    }
    let class_refs: Vec<String> = class_ref_set.into_iter().collect();

    let mut risky_apis = Vec::new();
    for c in &class_refs {
        if RISKY_JAVA_TOKENS.iter().any(|t| c.contains(t)) {
            risky_apis.push(c.clone());
        }
    }
    for s in &string_literals {
        if (s.contains("FilterMap") || s.contains("StandardContext") || s.contains("filterStart"))
            && !risky_apis.contains(s)
        {
            risky_apis.push(s.clone());
        }
    }

    let mut extracted_keys = Vec::new();
    let mut extracted_paths = Vec::new();
    let mut markers = Vec::new();
    for s in &string_literals {
        if s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            extracted_keys.push(s.clone());
        }
        if s.starts_with('/') && s.len() > 1 && s.len() <= 128 && !s.contains(' ') {
            extracted_paths.push(s.clone());
        }
        if matches!(s.as_str(), "->|" | "|<-" | "$$$") || s.contains("->|") || s.contains("|<-") {
            markers.push(s.clone());
        }
    }

    let cls_low = this_class.to_ascii_lowercase();
    let has_filter = interfaces.iter().any(|x| x.contains("servlet/Filter"));
    let has_servlet = interfaces.iter().any(|x| x.contains("servlet/Servlet"));
    let has_cipher = class_refs.iter().any(|x| x.contains("javax/crypto/Cipher"));
    let has_loader = super_class.contains("ClassLoader") || class_refs.iter().any(|x| x.contains("ClassLoader"));
    let has_tomcat = class_refs.iter().any(|x| x.contains("StandardContext") || x.contains("ApplicationContext"))
        || string_literals.iter().any(|x| x.contains("filterStart") || x.contains("FilterMap"));
    let has_exec = class_refs.iter().any(|x| x.contains("Runtime") || x.contains("ProcessBuilder"));

    let classification = if cls_low.contains("godzilla") || (has_filter && has_cipher && has_loader) {
        "Tomcat Filter 内存马 / 哥斯拉类载荷".to_string()
    } else if cls_low.contains("behinder") || (has_loader && has_cipher) {
        "加密 Webshell / 冰蝎类载荷".to_string()
    } else if has_filter && has_tomcat {
        "Tomcat Filter 内存马 / 注入器".to_string()
    } else if has_servlet && has_tomcat {
        "Tomcat Servlet 内存马".to_string()
    } else if has_exec {
        "命令执行类 Java 字节码".to_string()
    } else if has_loader {
        "动态类加载器 Java 字节码".to_string()
    } else {
        "Java 字节码 (.class)".to_string()
    };

    let exact_bytes = &data[..pos];
    let report = JavaClassReport {
        version: format!("{}.{}", major, minor),
        this_class,
        super_class,
        interfaces,
        fields,
        methods,
        string_literals,
        class_refs,
        risky_apis,
        extracted_keys,
        extracted_paths,
        markers,
        classification,
        byte_len: pos,
        sha256: sha256_hex(exact_bytes),
    };
    Some((report, pos))
}

pub fn inspect_java_class(data: &[u8]) -> Option<JavaClassReport> {
    parse_java_class_inner(data).map(|(r, _)| r)
}

// ---------------- Java Serialization (0xACED0005) Parser ----------------

pub fn inspect_java_serialized(data: &[u8]) -> Option<JavaSerializedReport> {
    if data.len() < 8 || data[0..4] != [0xac, 0xed, 0x00, 0x05] {
        return None;
    }

    let mut strings = Vec::new();
    let mut seen_s = BTreeSet::new();
    let mut class_names = Vec::new();
    let mut seen_c = BTreeSet::new();

    // Extract length-prefixed UTF-8 sequences common in Java ObjectOutputStream (TC_CLASSDESC/TC_STRING)
    let mut pos = 4usize;
    while pos + 3 < data.len() {
        let marker = data[pos];
        if matches!(marker, 0x72 | 0x74 | 0x78) {
            let ln = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
            if ln >= 3 && ln <= 256 && pos + 3 + ln <= data.len() {
                let sslice = &data[pos + 3..pos + 3 + ln];
                if sslice.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                    let s = String::from_utf8_lossy(sslice).to_string();
                    if is_java_class_descriptor(&s) {
                        if seen_c.insert(s.clone()) && class_names.len() < 120 {
                            class_names.push(s);
                        }
                    } else if seen_s.insert(s.clone()) && strings.len() < 160 {
                        strings.push(s);
                    }
                    pos += 3 + ln;
                    continue;
                }
            }
        }
        pos += 1;
    }

    // Fallback scan for dotted/slashed class names anywhere in stream
    let mut run_start = None;
    for (idx, &b) in data.iter().enumerate() {
        let ok = b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'$' | b';' | b'[' | b'/');
        if ok {
            if run_start.is_none() {
                run_start = Some(idx);
            }
        } else if let Some(st) = run_start.take() {
            if idx - st >= 8 && idx - st <= 140 {
                let s = String::from_utf8_lossy(&data[st..idx]).to_string();
                if is_java_class_descriptor(&s) && seen_c.insert(s.clone()) && class_names.len() < 120 {
                    class_names.push(s);
                }
            }
        }
    }

    let mut gadgets = Vec::new();
    let mut seen_g = BTreeSet::new();
    let combined_iter = class_names.iter().chain(strings.iter());
    for item in combined_iter {
        for &tok in GADGET_TOKENS {
            if item.contains(tok) && seen_g.insert(tok.to_string()) {
                gadgets.push(tok.to_string());
            }
        }
    }

    // Scan for nested CAFEBABE bytecode blocks inside the serialized stream (e.g. TemplatesImpl._bytecodes)
    let mut nested_classes = Vec::new();
    let mut scan = 4usize;
    while scan + 16 < data.len() && nested_classes.len() < 8 {
        let Some(rel) = find_subslice(&data[scan..], &[0xca, 0xfe, 0xba, 0xbe]) else {
            break;
        };
        let abs = scan + rel;
        if let Some((rep, consumed)) = parse_java_class_inner(&data[abs..]) {
            nested_classes.push(rep);
            scan = abs + consumed.max(16);
        } else {
            scan = abs + 4;
        }
    }

    Some(JavaSerializedReport {
        byte_len: data.len(),
        sha256: sha256_hex(data),
        strings,
        class_names,
        gadgets,
        nested_classes,
    })
}

fn is_java_class_descriptor(s: &str) -> bool {
    let trimmed = s.trim_start_matches('[').trim_start_matches('L').trim_end_matches(';');
    if trimmed.len() < 6 || !trimmed.contains('.') {
        return false;
    }
    let prefixes = [
        "java.", "javax.", "org.", "com.", "net.", "sun.", "jdk.", "cn.", "io.", "me.",
    ];
    prefixes.iter().any(|p| trimmed.starts_with(p))
}

// ---------------- Helpers for HTTP forensic parsing ----------------

fn extract_cookie_value(cookie_hdr: &str, name: &str) -> Option<String> {
    let target = name.to_ascii_lowercase();
    for part in cookie_hdr.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim().to_ascii_lowercase() == target {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn push_shiro_b64(b64: &str, seen: &mut BTreeSet<String>, out: &mut Vec<(String, [u8; 16])>) {
    let trimmed = b64.trim();
    if trimmed.is_empty() || !seen.insert(trimmed.to_string()) {
        return;
    }
    if let Some(raw) = base64_decode(trimmed) {
        if raw.len() == 16 {
            let mut k = [0u8; 16];
            k.copy_from_slice(&raw);
            out.push((trimmed.to_string(), k));
        }
    }
}

fn collect_shiro_keys(custom_key: Option<&str>) -> Vec<(String, [u8; 16])> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(ck) = custom_key {
        let t = ck.trim();
        if !t.is_empty() {
            push_shiro_b64(t, &mut seen, &mut out);
            if t.len() == 16 && seen.insert(format!("raw:{}", t)) {
                let mut k = [0u8; 16];
                k.copy_from_slice(t.as_bytes());
                out.push((format!("raw:{}", t), k));
            }
        }
    }
    for &k in SHIRO_DEFAULT_KEYS {
        push_shiro_b64(k, &mut seen, &mut out);
    }
    out
}

fn try_decrypt_shiro_cookie(
    cookie_b64: &str,
    keys: &[(String, [u8; 16])],
) -> Option<(String, String, Vec<u8>)> {
    let normalized = cookie_b64.replace(' ', "+");
    let raw = base64_decode(&normalized)?;
    if raw.len() < 32 {
        return None;
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&raw[..16]);
    let ct = &raw[16..];

    for (key_b64, key) in keys {
        // 1. Apache Shiro 1.4.2+ AES-128-GCM (16-byte IV + ciphertext + 16-byte tag)
        if ct.len() >= 24 {
            if let Some(pt) = aes128_gcm_decrypt(ct, key, &iv) {
                if pt.starts_with(&[0xac, 0xed, 0x00, 0x05]) {
                    return Some((key_b64.clone(), "AES-128-GCM".to_string(), pt));
                }
            }
        }
        // 2. Apache Shiro <1.4.2 AES-128-CBC (16-byte IV + padded ciphertext)
        if ct.len() % 16 == 0 {
            if let Some(pt) = aes128_cbc_decrypt(ct, key, &iv) {
                if pt.starts_with(&[0xac, 0xed, 0x00, 0x05]) {
                    return Some((key_b64.clone(), "AES-128-CBC".to_string(), pt));
                }
            }
        }
    }
    None
}

fn looks_like_command_or_text(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    let hints = [
        "cat ", "ls ", "id", "whoami", "uname", "pwd", "wget ", "curl ", "bash", "sh ", "/etc/",
        "/bin/", "/tmp/", "/var/", "/usr/", "cmd", "powershell", "echo ", "chmod ", "nc ", "python",
        "flag", "root:", "select ", "http://", "https://",
    ];
    if hints.iter().any(|h| low.contains(h)) {
        return true;
    }
    s.len() >= 4 && printable_ratio(s.as_bytes()) >= 0.95 && s.bytes().any(|b| b.is_ascii_alphabetic())
}

fn try_decode_b64_text(raw: &str) -> Option<String> {
    let trimmed = url_decode(raw.trim());
    if trimmed.len() < 4 || trimmed.len() > 2048 {
        return None;
    }
    let dec = base64_decode(&trimmed)?;
    if dec.len() < 2 || printable_ratio(&dec) < 0.85 {
        return None;
    }
    let text = String::from_utf8_lossy(&dec).to_string();
    if looks_like_command_or_text(&text) {
        Some(text)
    } else {
        None
    }
}

fn detect_b64_binary(val: &str) -> Option<(&'static str, &'static str, Vec<u8>)> {
    let v = val.trim();
    if v.len() < 16 {
        return None;
    }
    let (prefix_match, expected_ext, expected_fmt) = if v.starts_with("yv66vg") {
        (true, "class", "java_class")
    } else if v.starts_with("rO0AB") {
        (true, "ser", "java_ser")
    } else if v.starts_with("H4sI") {
        (true, "gz", "gzip")
    } else if v.starts_with("UEsDB") {
        (true, "zip", "zip")
    } else if v.starts_with("iVBOR") {
        (true, "png", "png")
    } else if v.starts_with("TVqQ") {
        (true, "exe", "pe_exe")
    } else {
        (false, "", "")
    };
    if !prefix_match {
        return None;
    }
    let decoded = base64_decode(v)?;
    if decoded.len() < 8 {
        return None;
    }
    // Sanity-check magic bytes
    let ok = match expected_fmt {
        "java_class" => is_valid_java_class_header(&decoded),
        "java_ser" => decoded.starts_with(&[0xac, 0xed, 0x00, 0x05]),
        "gzip" => decoded.starts_with(&[0x1f, 0x8b, 0x08]),
        "zip" => decoded.starts_with(&[0x50, 0x4b, 0x03, 0x04]),
        "png" => decoded.starts_with(&[0x89, 0x50, 0x4e, 0x47]),
        "pe_exe" => decoded.starts_with(b"MZ"),
        _ => false,
    };
    if ok {
        Some((expected_ext, expected_fmt, decoded))
    } else {
        None
    }
}

fn sanitize_artifact_name(raw: &str, fallback: &str) -> String {
    let mut s = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    s = s.replace("..", "_");
    while s.starts_with('.') || s.starts_with('-') || s.starts_with('_') {
        s.remove(0);
    }
    if s.is_empty() {
        fallback.to_string()
    } else {
        s.chars().take(96).collect()
    }
}

fn is_benign_crl_txn(tx: &HttpTxn) -> bool {
    let path_low = tx.path.to_ascii_lowercase();
    let res_ct = tx.res_content_type.to_ascii_lowercase();
    tx.status == 304
        || path_low.ends_with(".crl")
        || path_low.contains("authrootstl.cab")
        || res_ct.contains("pkix-crl")
        || res_ct.contains("ms-cab-compressed")
}

// ---------------- Main Entry Point ----------------

pub fn analyze_forensics(
    net: &NetworkAnalysis,
    http: &HttpAnalysis,
    custom_key: Option<&str>,
) -> ForensicsReport {
    let mut report = ForensicsReport::default();
    let shiro_keys = collect_shiro_keys(custom_key);

    let mut seen_cookies = BTreeSet::new();
    let mut delete_me_cookies = BTreeSet::new();
    let mut failed_keys_set = BTreeSet::new();
    let mut decrypted_cookie_hashes = BTreeSet::new();
    let mut seen_classes_sha = BTreeSet::new();
    let mut seen_ser_sha = BTreeSet::new();
    let mut artifact_idx = 0usize;

    // Pre-pass: identify every rememberMe cookie value that triggered `rememberMe=deleteMe` on ANY response
    // (including after a 302 redirect from GET / -> GET /login;jsessionid=...).
    for tx in &http.txns {
        if let Some(cookie_hdr) = tx.req_headers.get("cookie") {
            if let Some(rm) = extract_cookie_value(cookie_hdr, "rememberMe") {
                let set_cookie = tx
                    .res_headers
                    .get("set-cookie")
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                if set_cookie.contains("rememberme=deleteme") {
                    delete_me_cookies.insert(rm);
                }
            }
        }
    }

    let mut first_cmd_event: BTreeMap<String, String> = BTreeMap::new();
    let mut first_frame_by_txn: BTreeMap<String, String> = BTreeMap::new();

    // 1. Inspect every HTTP transaction
    for tx in &http.txns {
        let txn_key = format!("{}#{}", tx.stream_id, tx.txn_id);
        let mut signal_tag = String::new();
        let mut is_noise = false;

        // 1a. Shiro rememberMe analysis
        let mut is_shiro_probe = false;
        let mut is_shiro_key_hit = false;
        let mut is_shiro_oversized = false;
        if let Some(cookie_hdr) = tx.req_headers.get("cookie") {
            if let Some(rm) = extract_cookie_value(cookie_hdr, "rememberMe") {
                report.shiro.total_requests += 1;
                if report.shiro.first_ts_ns == 0 || tx.req_ts_ns < report.shiro.first_ts_ns {
                    report.shiro.first_ts_ns = tx.req_ts_ns;
                }
                if tx.req_ts_ns > report.shiro.last_ts_ns {
                    report.shiro.last_ts_ns = tx.req_ts_ns;
                }
                seen_cookies.insert(rm.clone());

                let set_cookie = tx.res_headers.get("set-cookie").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                let has_del = set_cookie.contains("rememberme=deleteme");
                let cookie_failed_somewhere = delete_me_cookies.contains(&rm);
                if has_del {
                    report.shiro.delete_me_responses += 1;
                }
                let rm_len = rm.len();
                if rm_len <= 8 || rm == "1" {
                    report.shiro.probe_count += 1;
                    is_shiro_probe = true;
                } else if rm_len >= 512 {
                    is_shiro_oversized = true;
                    report.shiro.oversized_txns.push(ShiroKeyHit {
                        stream_id: tx.stream_id.clone(),
                        txn_id: tx.txn_id.clone(),
                        method: tx.method.clone(),
                        path: tx.path.clone(),
                        cookie_len: rm_len,
                        status: tx.status,
                        has_delete_me: has_del,
                    });
                } else if !has_del && !cookie_failed_somewhere && tx.status == 200 {
                    is_shiro_key_hit = true;
                    report.shiro.key_hit_txns.push(ShiroKeyHit {
                        stream_id: tx.stream_id.clone(),
                        txn_id: tx.txn_id.clone(),
                        method: tx.method.clone(),
                        path: tx.path.clone(),
                        cookie_len: rm_len,
                        status: tx.status,
                        has_delete_me: has_del,
                    });
                } else {
                    is_shiro_probe = true;
                }

                // Attempt decryption: always decrypt non-failed (key-hit & oversized) cookies;
                // for failed probe cookies, record the tried weak key name separately (up to 48).
                if rm_len >= 32 {
                    let ch = sha256_hex(rm.as_bytes());
                    if decrypted_cookie_hashes.insert(ch) {
                        if let Some((key_b64, mode, pt)) = try_decrypt_shiro_cookie(&rm, &shiro_keys) {
                            if cookie_failed_somewhere && rm_len < 512 {
                                if failed_keys_set.insert(key_b64.clone()) && report.shiro.failed_keys_tried.len() < 64 {
                                    report.shiro.failed_keys_tried.push(key_b64.clone());
                                }
                            } else if report.shiro.decrypted.len() < 24 {
                                // Only promote matched_key from a real key-hit or oversized payload!
                                if report.shiro.matched_key.is_none() || (rm_len >= 512 && report.shiro.decrypted.iter().all(|d| d.plaintext_len < 256)) {
                                    report.shiro.matched_key = Some(key_b64.clone());
                                    report.shiro.matched_mode = Some(mode.clone());
                                }
                                let ser = inspect_java_serialized(&pt);
                                let fmt = if ser.is_some() { "java_ser" } else { "binary" };
                                if let Some(ref sr) = ser {
                                    if seen_ser_sha.insert(sr.sha256.clone()) {
                                        report.java_serialized.push(sr.clone());
                                    }
                                    for nc in &sr.nested_classes {
                                        if seen_classes_sha.insert(nc.sha256.clone()) {
                                            report.java_classes.push(nc.clone());
                                        }
                                    }
                                }
                                let ser_sha = sha256_hex(&pt);
                                if !report.artifacts.iter().any(|a| a.sha256 == ser_sha) {
                                    artifact_idx += 1;
                                    let safe_prefix = if rm_len >= 512 { "shiro_exploit" } else { "shiro_keyhit" };
                                    report.artifacts.push(ExtractedBinaryArtifact {
                                        id: format!("art:{}", artifact_idx),
                                        source: "shiro_cookie".to_string(),
                                        stream_id: tx.stream_id.clone(),
                                        txn_id: tx.txn_id.clone(),
                                        param_name: "rememberMe".to_string(),
                                        suggested_name: format!("{}_{:02}.ser", safe_prefix, artifact_idx),
                                        format: fmt.to_string(),
                                        ext: "ser".to_string(),
                                        data: pt.clone(),
                                        sha256: ser_sha,
                                        java_class: None,
                                        java_ser: ser.clone(),
                                    });
                                }
                                report.shiro.decrypted.push(ShiroDecryptedPayload {
                                    stream_id: tx.stream_id.clone(),
                                    txn_id: tx.txn_id.clone(),
                                    method: tx.method.clone(),
                                    path: tx.path.clone(),
                                    key_b64,
                                    cipher_mode: mode,
                                    plaintext_len: pt.len(),
                                    format: fmt.to_string(),
                                    serialized: ser,
                                    raw_data: pt,
                                });
                            }
                        }
                    }
                }
            }
        }

        // 1b. Non-standard / suspicious HTTP headers & echo probes
        let mut txn_has_cmd = false;
        let mut txn_has_echo = false;
        for (k, v) in &tx.req_headers {
            let kl = k.to_ascii_lowercase();
            if STANDARD_HTTP_HEADERS.contains(&kl.as_str()) {
                continue;
            }
            let echoed = tx.res_headers.get(&kl).map(|rv| rv.trim() == v.trim()).unwrap_or(false);
            let decoded_val = try_decode_b64_text(v);
            let is_param = PARAM_HEADERS.contains(&kl.as_str());
            let kind = if echoed {
                txn_has_echo = true;
                "header_echo"
            } else if decoded_val.is_some() {
                txn_has_cmd = true;
                "b64_command"
            } else if is_param {
                "param_header"
            } else {
                "custom_header"
            };
            if let Some(ref dv) = decoded_val {
                first_cmd_event.insert(txn_key.clone(), format!("{}: {}", k, dv.trim()));
            }
            report.suspicious_headers.push(SuspiciousHeaderHit {
                stream_id: tx.stream_id.clone(),
                txn_id: tx.txn_id.clone(),
                direction: "req".to_string(),
                name: k.clone(),
                value: v.clone(),
                decoded_value: decoded_val,
                kind: kind.to_string(),
                path: tx.path.clone(),
            });
        }

        // 1c. Delimited HTTP response frames ($$$<b64>$$$ [optional trailing HTML] or ->|...|<-)
        if !tx.res_body.is_empty() && tx.res_body.len() <= 512 * 1024 {
            let res_txt = String::from_utf8_lossy(&tx.res_body);
            let trimmed = res_txt.trim();
            if let Some(after) = trimmed.strip_prefix("$$$") {
                let inner = match after.find("$$$") {
                    Some(end_idx) => &after[..end_idx],
                    None => after,
                };
                let compact: String = inner.trim().chars().filter(|c| !c.is_whitespace()).collect();
                if compact.len() >= 8 {
                    if let Some(dec) = base64_decode(&compact) {
                        if printable_ratio(&dec) >= 0.75 {
                            let dtxt = String::from_utf8_lossy(&dec).to_string();
                            let prev = dtxt.chars().take(180).collect::<String>();
                            first_frame_by_txn.insert(txn_key.clone(), prev.clone());
                            report.decoded_frames.push(DecodedFrameHit {
                                stream_id: tx.stream_id.clone(),
                                txn_id: tx.txn_id.clone(),
                                source: "http_res".to_string(),
                                kind: "dollar_b64".to_string(),
                                preview: prev,
                                decoded: dtxt.chars().take(32768).collect(),
                                raw_len: dec.len(),
                            });
                        }
                    }
                }
            }
            if let Some(spos) = trimmed.find("->|") {
                if let Some(erel) = trimmed[spos + 3..].find("|<-") {
                    let inner = trimmed[spos + 3..spos + 3 + erel].to_string();
                    first_frame_by_txn.insert(txn_key.clone(), format!("->|{}|<-", inner));
                    report.decoded_frames.push(DecodedFrameHit {
                        stream_id: tx.stream_id.clone(),
                        txn_id: tx.txn_id.clone(),
                        source: "http_res".to_string(),
                        kind: "arrow_marker".to_string(),
                        preview: inner.chars().take(180).collect(),
                        decoded: inner,
                        raw_len: erel,
                    });
                }
            }
        }

        // 1d. Base64-encoded binary payloads in HTTP request body (e.g., dy=yv66vg...)
        let mut txn_has_bytecode = false;
        if !tx.req_body.is_empty() && tx.req_body.len() <= 2 * 1024 * 1024 {
            let body_str = String::from_utf8_lossy(&tx.req_body);
            let mut candidates: Vec<(String, String)> = Vec::new();
            if body_str.contains('=') {
                for pair in body_str.split('&') {
                    if let Some((pk, pv)) = pair.split_once('=') {
                        let dec_v = url_decode(pv.trim());
                        if dec_v.len() >= 16 {
                            candidates.push((pk.trim().to_string(), dec_v));
                        }
                    }
                }
            } else {
                candidates.push(("body".to_string(), body_str.trim().to_string()));
            }
            for (pk, pv) in candidates {
                if let Some((ext, fmt, raw_bytes)) = detect_b64_binary(&pv) {
                    let mut jc = None;
                    let mut js = None;
                    let mut fname = format!("b64_{}_{:02}.{}", sanitize_artifact_name(&pk, "param"), artifact_idx + 1, ext);
                    if fmt == "java_class" {
                        if let Some(rep) = inspect_java_class(&raw_bytes) {
                            txn_has_bytecode = true;
                            fname = format!("java_{}.class", sanitize_artifact_name(&rep.this_class, "class"));
                            if seen_classes_sha.insert(rep.sha256.clone()) {
                                report.java_classes.push(rep.clone());
                            }
                            jc = Some(rep);
                        }
                    } else if fmt == "java_ser" {
                        if let Some(rep) = inspect_java_serialized(&raw_bytes) {
                            txn_has_bytecode = true;
                            if seen_ser_sha.insert(rep.sha256.clone()) {
                                report.java_serialized.push(rep.clone());
                            }
                            for nc in &rep.nested_classes {
                                if seen_classes_sha.insert(nc.sha256.clone()) {
                                    report.java_classes.push(nc.clone());
                                }
                            }
                            js = Some(rep);
                        }
                    }
                    artifact_idx += 1;
                    let art_sha = sha256_hex(&raw_bytes);
                    // Avoid duplicate disk artifacts for identical binary blobs
                    if !report.artifacts.iter().any(|a| a.sha256 == art_sha) {
                        report.artifacts.push(ExtractedBinaryArtifact {
                            id: format!("art:{}", artifact_idx),
                            source: "http_b64_param".to_string(),
                            stream_id: tx.stream_id.clone(),
                            txn_id: tx.txn_id.clone(),
                            param_name: pk,
                            suggested_name: fname,
                            format: fmt.to_string(),
                            ext: ext.to_string(),
                            data: raw_bytes,
                            sha256: art_sha,
                            java_class: jc,
                            java_ser: js,
                        });
                    }
                }
            }
        }

        // Also check direct raw binary HTTP request/response bodies for CAFEBABE / ACED0005
        for (src, body) in [("http_req", &tx.req_body), ("http_res", &tx.res_body)] {
            if is_valid_java_class_header(body) {
                if let Some(rep) = inspect_java_class(body) {
                    if src == "http_req" {
                        txn_has_bytecode = true;
                    }
                    if seen_classes_sha.insert(rep.sha256.clone()) {
                        report.java_classes.push(rep.clone());
                    }
                }
            } else if body.len() >= 8 && body[0..4] == [0xac, 0xed, 0x00, 0x05] {
                if let Some(rep) = inspect_java_serialized(body) {
                    if seen_ser_sha.insert(rep.sha256.clone()) {
                        report.java_serialized.push(rep.clone());
                    }
                }
            }
        }

        // Assign high-signal vs noise tag for HTTP UI
        if txn_has_bytecode {
            signal_tag = "Java字节码".to_string();
        } else if txn_has_cmd {
            signal_tag = "命令执行".to_string();
        } else if txn_has_echo {
            signal_tag = "回显探测".to_string();
        } else if is_shiro_key_hit {
            signal_tag = "Shiro Key命中".to_string();
        } else if is_shiro_oversized {
            signal_tag = "Shiro载荷".to_string();
        } else if is_shiro_probe {
            signal_tag = "Shiro探针".to_string();
            is_noise = true;
        } else if is_benign_crl_txn(tx) {
            signal_tag = "CRL/OCSP噪声".to_string();
            is_noise = true;
        }
        if !signal_tag.is_empty() {
            report.txn_tags.insert(txn_key, (signal_tag, is_noise));
        }
    }

    report.shiro.distinct_cookies = seen_cookies.len();

    // 2. Build chronological attack-chain timeline
    if report.shiro.total_requests > 0 {
        let mut detail = format!(
            "共 {} 次携带 rememberMe Cookie（{} 种不同密文，{} 次返回 deleteMe，{} 个失败弱口令已识别）",
            report.shiro.total_requests,
            report.shiro.distinct_cookies,
            report.shiro.delete_me_responses,
            report.shiro.failed_keys_tried.len()
        );
        if let Some(ref kh) = report.shiro.key_hit_txns.first() {
            detail.push_str(&format!(
                "；首个未返回 deleteMe 的真实 Key 命中请求：{} {} {} (len={})",
                kh.stream_id, kh.method, kh.path, kh.cookie_len
            ));
        }
        if let Some(ref mk) = report.shiro.matched_key {
            let mm = report.shiro.matched_mode.as_deref().unwrap_or("AES");
            detail.push_str(&format!("；命中 Key: {} [{}]", mk, mm));
        }
        let sev = if report.shiro.matched_key.is_some() || !report.shiro.oversized_txns.is_empty() {
            "critical"
        } else {
            "high"
        };
        report.timeline.push(TimelineEvent {
            ts_ns: report.shiro.first_ts_ns,
            severity: sev.to_string(),
            stage: "Shiro 爆破与利用".to_string(),
            title: if report.shiro.matched_key.is_some() {
                "Apache Shiro rememberMe Key 命中并解密".to_string()
            } else {
                "Apache Shiro rememberMe Key 探测 / 枚举".to_string()
            },
            detail,
            stream_id: report
                .shiro
                .key_hit_txns
                .first()
                .map(|x| x.stream_id.clone())
                .unwrap_or_default(),
            txn_id: report
                .shiro
                .key_hit_txns
                .first()
                .map(|x| x.txn_id.clone())
                .unwrap_or_default(),
        });
    }

    for tx in &http.txns {
        let txn_key = format!("{}#{}", tx.stream_id, tx.txn_id);
        let tag = report.txn_tags.get(&txn_key).map(|(t, _)| t.as_str()).unwrap_or("");
        match tag {
            "回显探测" => {
                let hdr_summary = report
                    .suspicious_headers
                    .iter()
                    .filter(|h| h.stream_id == tx.stream_id && h.txn_id == tx.txn_id && h.kind == "header_echo")
                    .map(|h| format!("{}: {}", h.name, h.value))
                    .collect::<Vec<_>>()
                    .join("; ");
                report.timeline.push(TimelineEvent {
                    ts_ns: tx.req_ts_ns,
                    severity: "high".to_string(),
                    stage: "回显链探测".to_string(),
                    title: format!("异常请求头原样回显 ({} {})", tx.method, tx.path),
                    detail: format!("{} | rememberMe Cookie 长度 {}", hdr_summary,
                        tx.req_headers.get("cookie").map(|c| c.len()).unwrap_or(0)),
                    stream_id: tx.stream_id.clone(),
                    txn_id: tx.txn_id.clone(),
                });
            }
            "命令执行" => {
                let cmd = first_cmd_event.get(&txn_key).cloned().unwrap_or_default();
                let resp = first_frame_by_txn.get(&txn_key).cloned().unwrap_or_default();
                let first_line = resp.lines().next().unwrap_or("").to_string();
                let detail = if first_line.is_empty() {
                    cmd
                } else {
                    format!("{} -> 回显: {} (共 {} 字符)", cmd, first_line, resp.len())
                };
                report.timeline.push(TimelineEvent {
                    ts_ns: tx.req_ts_ns,
                    severity: "critical".to_string(),
                    stage: "远程命令执行".to_string(),
                    title: format!("通过请求头下发 Base64 命令 ({} {})", tx.method, tx.path),
                    detail,
                    stream_id: tx.stream_id.clone(),
                    txn_id: tx.txn_id.clone(),
                });
            }
            "Java字节码" => {
                let mut parts = Vec::new();
                if let Some(p) = tx.req_headers.get("p") {
                    parts.push(format!("p={}", p));
                }
                if let Some(pt) = tx.req_headers.get("path") {
                    parts.push(format!("path={}", pt));
                }
                if let Some(art) = report
                    .artifacts
                    .iter()
                    .find(|a| a.stream_id == tx.stream_id && a.txn_id == tx.txn_id && a.java_class.is_some())
                    .or_else(|| report.artifacts.iter().find(|a| a.stream_id == tx.stream_id && a.txn_id == tx.txn_id))
                {
                    if let Some(ref jc) = art.java_class {
                        let key_info = if !jc.extracted_keys.is_empty() {
                            format!(" key={}", jc.extracted_keys.join(","))
                        } else {
                            String::new()
                        };
                        parts.push(format!("class={} ({}{})", jc.this_class, jc.classification, key_info));
                    } else if let Some(ref js) = art.java_ser {
                        parts.push(format!("ser={}B gadgets={}", js.byte_len, js.gadgets.join(",")));
                    }
                }
                if let Some(resp) = first_frame_by_txn.get(&txn_key) {
                    parts.push(format!("响应={}", resp));
                }
                report.timeline.push(TimelineEvent {
                    ts_ns: tx.req_ts_ns,
                    severity: "critical".to_string(),
                    stage: "内存马注入".to_string(),
                    title: format!("上传 Java 字节码载荷 ({} {})", tx.method, tx.path),
                    detail: parts.join(" | "),
                    stream_id: tx.stream_id.clone(),
                    txn_id: tx.txn_id.clone(),
                });
            }
            _ => {}
        }
    }
    report.timeline.sort_by_key(|e| e.ts_ns);

    // 3. Build host/endpoint profiles
    let mut host_map: BTreeMap<String, (usize, u64, BTreeSet<String>, BTreeSet<String>, usize, BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for st in &net.streams {
        let ce = host_map.entry(st.client_ip.clone()).or_default();
        ce.0 += st.packet_count;
        ce.1 += st.total_bytes as u64;
        ce.2.insert(format!("{}:{}", st.server_ip, st.server_port));
        ce.3.insert("client".to_string());

        let se = host_map.entry(st.server_ip.clone()).or_default();
        se.0 += st.packet_count;
        se.1 += st.total_bytes as u64;
        se.2.insert(st.client_ip.clone());
        se.3.insert("server".to_string());
    }
    for tx in &http.txns {
        let src_ip = net
            .streams
            .iter()
            .find(|s| s.id == tx.stream_id)
            .map(|s| s.client_ip.clone())
            .unwrap_or_default();
        if !src_ip.is_empty() {
            let e = host_map.entry(src_ip).or_default();
            e.4 += 1;
            if let Some(ua) = tx.req_headers.get("user-agent") {
                e.5.insert(ua.clone());
                let ual = ua.to_ascii_lowercase();
                if (ual.contains("baiduspider") || ual.contains("googlebot") || ual.contains("bingbot"))
                    && (tx.req_headers.contains_key("cookie") && tx.req_headers["cookie"].contains("rememberMe=")
                        || tx.method == "POST")
                {
                    e.6.insert("伪造爬虫 User-Agent 发起攻击流量".to_string());
                }
            }
            if is_benign_crl_txn(tx) {
                if let Some(dst_ip) = net.streams.iter().find(|s| s.id == tx.stream_id).map(|s| s.server_ip.clone()) {
                    host_map.entry(dst_ip).or_default().6.insert("疑似系统证书 CRL/OCSP 背景流量".to_string());
                }
            }
        }
    }
    report.host_profiles = host_map
        .into_iter()
        .map(|(ip, (packets, bytes, peers, roles, http_txns, uas, notes))| {
            let role = if roles.contains("client") && roles.contains("server") {
                "client/server"
            } else if roles.contains("server") {
                "server"
            } else {
                "client"
            };
            HostProfile {
                ip,
                role: role.to_string(),
                packets,
                bytes,
                peers: peers.into_iter().take(12).collect(),
                http_txns,
                user_agents: uas.into_iter().take(6).collect(),
                notes: notes.into_iter().collect(),
            }
        })
        .collect();

    report
}
