//! Command line, orchestration and output formats (text, JSONL, SARIF, CycloneDX CBOM).

use crate::fsx;
use crate::gostr::{clean, fields, quote};
use crate::json::{self, J};
use crate::scan::{self, Ctx, FileData, Finding};
use crate::sha256::sha256;
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

pub const VERSION: &str = "0.5.0";
const USAGE: &str = include_str!("usage.txt");

fn usage() {
    eprint!("{USAGE}");
}

struct Opts {
    format: Vec<u8>,
    baseline: Vec<u8>,
    write_baseline: Vec<u8>,
    fail: bool,
    version: bool,
    fail_any: bool,
    no_evidence: bool,
    max_files: i64,
    max_bytes: i64,
}

fn parse_bool(s: &[u8]) -> Option<bool> {
    match s {
        b"1" | b"t" | b"T" | b"TRUE" | b"true" | b"True" => Some(true),
        b"0" | b"f" | b"F" | b"FALSE" | b"false" | b"False" => Some(false),
        _ => None,
    }
}

fn underscore_ok(s: &[u8]) -> bool {
    let mut saw = b'^';
    let mut s = s;
    if !s.is_empty() && (s[0] == b'-' || s[0] == b'+') {
        s = &s[1..];
    }
    let mut i = 0;
    let mut hex = false;
    if s.len() >= 2 && s[0] == b'0' && matches!(s[1].to_ascii_lowercase(), b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = s[1].eq_ignore_ascii_case(&b'x');
    }
    while i < s.len() {
        let c = s[i];
        if c.is_ascii_digit() || (hex && (b'a'..=b'f').contains(&c.to_ascii_lowercase())) {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else {
            if saw == b'_' {
                return false;
            }
            saw = b'!';
        }
        i += 1;
    }
    saw != b'_'
}

/// strconv.ParseInt(s, 0, 64); Err("parse error" | "value out of range") as the flag package reports.
fn parse_int(s0: &[u8]) -> Result<i64, &'static str> {
    const SYNTAX: &str = "parse error";
    const RANGE: &str = "value out of range";
    if s0.is_empty() {
        return Err(SYNTAX);
    }
    let mut s = s0;
    let mut neg = false;
    if s[0] == b'+' || s[0] == b'-' {
        neg = s[0] == b'-';
        s = &s[1..];
        if s.is_empty() {
            return Err(SYNTAX);
        }
    }
    let us0 = s;
    let mut base = 10u64;
    if s[0] == b'0' {
        if s.len() >= 3 && s[1].eq_ignore_ascii_case(&b'b') {
            base = 2;
            s = &s[2..];
        } else if s.len() >= 3 && s[1].eq_ignore_ascii_case(&b'o') {
            base = 8;
            s = &s[2..];
        } else if s.len() >= 3 && s[1].eq_ignore_ascii_case(&b'x') {
            base = 16;
            s = &s[2..];
        } else {
            base = 8;
            s = &s[1..];
        }
    }
    let mut n: u64 = 0;
    let mut underscores = false;
    let cutoff = u64::MAX / base + 1;
    for &c in s {
        let d = match c {
            b'_' => {
                underscores = true;
                continue;
            }
            b'0'..=b'9' => (c - b'0') as u64,
            _ if c.to_ascii_lowercase().is_ascii_lowercase() => {
                (c.to_ascii_lowercase() - b'a' + 10) as u64
            }
            _ => return Err(SYNTAX),
        };
        if d >= base {
            return Err(SYNTAX);
        }
        if n >= cutoff {
            return Err(RANGE);
        }
        n *= base;
        let n1 = n.wrapping_add(d);
        if n1 < n {
            return Err(RANGE);
        }
        n = n1;
    }
    if underscores && !underscore_ok(us0) {
        return Err(SYNTAX);
    }
    let cut = 1u64 << 63;
    if !neg && n >= cut {
        return Err(RANGE);
    }
    if neg && n > cut {
        return Err(RANGE);
    }
    Ok(if neg {
        (n as i64).wrapping_neg()
    } else {
        n as i64
    })
}

enum ParseEnd {
    Ok(Vec<Vec<u8>>),
    Exit(i32),
}

fn failf(msg: String) -> ParseEnd {
    eprintln!("{msg}");
    usage();
    ParseEnd::Exit(2)
}

fn parse_flags(o: &mut Opts, mut args: Vec<Vec<u8>>) -> ParseEnd {
    loop {
        if args.is_empty() {
            return ParseEnd::Ok(args);
        }
        let s = args[0].clone();
        if s.len() < 2 || s[0] != b'-' {
            return ParseEnd::Ok(args);
        }
        let mut minuses = 1;
        if s[1] == b'-' {
            minuses += 1;
            if s.len() == 2 {
                args.remove(0);
                return ParseEnd::Ok(args);
            }
        }
        let mut name = s[minuses..].to_vec();
        if name.is_empty() || name[0] == b'-' || name[0] == b'=' {
            return failf(format!("bad flag syntax: {}", String::from_utf8_lossy(&s)));
        }
        args.remove(0);
        let mut value: Option<Vec<u8>> = None;
        if let Some(i) = name.iter().skip(1).position(|&c| c == b'=') {
            let i = i + 1;
            value = Some(name[i + 1..].to_vec());
            name.truncate(i);
        }
        let n = String::from_utf8_lossy(&name).into_owned();
        let is_bool = matches!(
            n.as_str(),
            "fail" | "version" | "fail-on-any" | "no-evidence"
        );
        let known = is_bool
            || matches!(
                n.as_str(),
                "format" | "baseline" | "write-baseline" | "max-files" | "max-bytes"
            );
        if !known {
            if n == "help" || n == "h" {
                usage();
                return ParseEnd::Exit(0);
            }
            return failf(format!("flag provided but not defined: -{n}"));
        }
        if is_bool {
            let v = match &value {
                Some(v) => match parse_bool(v) {
                    Some(b) => b,
                    None => {
                        return failf(format!(
                            "invalid boolean value {} for -{n}: parse error",
                            quote(v)
                        ))
                    }
                },
                None => true,
            };
            match n.as_str() {
                "fail" => o.fail = v,
                "version" => o.version = v,
                "fail-on-any" => o.fail_any = v,
                _ => o.no_evidence = v,
            }
            continue;
        }
        let value = match value {
            Some(v) => v,
            None if !args.is_empty() => args.remove(0),
            None => return failf(format!("flag needs an argument: -{n}")),
        };
        match n.as_str() {
            "format" => o.format = value,
            "baseline" => o.baseline = value,
            "write-baseline" => o.write_baseline = value,
            _ => match parse_int(&value) {
                Ok(v) => {
                    if n == "max-files" {
                        o.max_files = v
                    } else {
                        o.max_bytes = v
                    }
                }
                Err(e) => {
                    return failf(format!(
                        "invalid value {} for flag -{n}: {e}",
                        quote(&value)
                    ))
                }
            },
        }
    }
}

/// Go's *PathError text: "<op> <path>: <errno text>"
fn path_err(op: &str, path: &[u8], e: &io::Error) -> String {
    let mut msg = e.to_string();
    if let Some(p) = msg.rfind(" (os error ") {
        msg.truncate(p);
    }
    let mut c = msg.chars();
    let msg = match c.next() {
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
        None => msg,
    };
    format!("{op} {}: {msg}", String::from_utf8_lossy(path))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// fingerprint: stable across line shifts (file + algorithm + whitespace-free evidence).
fn fingerprint(x: &Finding) -> String {
    let mut d = Vec::new();
    d.extend_from_slice(&x.file);
    d.push(b'|');
    d.extend_from_slice(x.algorithm.as_bytes());
    d.push(b'|');
    d.extend_from_slice(x.kind.as_bytes());
    d.push(b'|');
    for f in fields(&x.evidence) {
        d.extend_from_slice(f);
    }
    hex(&sha256(&d)[..8])
}

fn fam_name(k: &str) -> &'static str {
    match k {
        "RSA" => "RSA",
        "DSA" => "DSA",
        "DH" => "Diffie-Hellman (finite field)",
        "EC" => "Elliptic curve (ECDH/ECDSA)",
        "ED" => "Curve25519/448 (X25519, Ed25519)",
        _ => "",
    }
}

fn write_jsonl(out: &mut Vec<u8>, all: &[Finding]) {
    for x in all {
        out.extend_from_slice(b"{\"file\":");
        json::write_str(out, &x.file);
        out.extend_from_slice(format!(",\"line\":{},\"algorithm\":", x.line).as_bytes());
        json::write_str(out, x.algorithm.as_bytes());
        out.extend_from_slice(b",\"kind\":");
        json::write_str(out, x.kind.as_bytes());
        out.extend_from_slice(b",\"evidence\":");
        json::write_str(out, &x.evidence);
        if !x.fingerprint.is_empty() {
            out.extend_from_slice(b",\"fingerprint\":");
            json::write_str(out, x.fingerprint.as_bytes());
        }
        out.extend_from_slice(b"}\n");
    }
}

fn sorted_fams(all: &[Finding]) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    for x in all {
        if !v.contains(&x.algorithm) {
            v.push(x.algorithm);
        }
    }
    v.sort();
    v
}

fn write_text(out: &mut Vec<u8>, all: &[Finding]) {
    for x in all {
        out.extend_from_slice(&x.file);
        out.extend_from_slice(format!(":{}  {:<4} {:<8} ", x.line, x.algorithm, x.kind).as_bytes());
        out.extend_from_slice(&x.evidence);
        out.push(b'\n');
    }
    out.extend_from_slice(format!("\n{} quantum-vulnerable findings", all.len()).as_bytes());
    for k in sorted_fams(all) {
        let n = all.iter().filter(|x| x.algorithm == k).count();
        out.extend_from_slice(format!(" | {}: {}", fam_name(k), n).as_bytes());
    }
    out.push(b'\n');
}

/// writeCBOM: CycloneDX 1.6 cryptographic bill of materials, one algorithm component per family, occurrences as evidence.
fn write_cbom(out: &mut Vec<u8>, all: &[Finding]) {
    let mut comps = Vec::new();
    for k in sorted_fams(all) {
        let occ: Vec<J> = all
            .iter()
            .filter(|x| x.algorithm == k)
            .map(|x| {
                J::Obj(vec![
                    ("additionalContext", J::Str(x.kind.as_bytes().to_vec())),
                    ("line", J::Int(x.line as i64)),
                    ("location", J::Str(x.file.clone())),
                ])
            })
            .collect();
        comps.push(J::Obj(vec![
            ("bom-ref", J::Str(format!("sqan:{k}").into_bytes())),
            (
                "cryptoProperties",
                J::Obj(vec![
                    (
                        "algorithmProperties",
                        J::Obj(vec![("nistQuantumSecurityLevel", J::Int(0))]),
                    ),
                    ("assetType", J::Str(b"algorithm".to_vec())),
                ]),
            ),
            ("evidence", J::Obj(vec![("occurrences", J::Arr(occ))])),
            ("name", J::Str(fam_name(k).as_bytes().to_vec())),
            ("type", J::Str(b"cryptographic-asset".to_vec())),
        ]));
    }
    let doc = J::Obj(vec![
        ("bomFormat", J::Str(b"CycloneDX".to_vec())),
        ("components", J::Arr(comps)),
        (
            "metadata",
            J::Obj(vec![(
                "tools",
                J::Obj(vec![(
                    "components",
                    J::Arr(vec![J::Obj(vec![
                        ("name", J::Str(b"sqan".to_vec())),
                        ("type", J::Str(b"application".to_vec())),
                        ("version", J::Str(VERSION.as_bytes().to_vec())),
                    ])]),
                )]),
            )]),
        ),
        ("specVersion", J::Str(b"1.6".to_vec())),
        ("version", J::Int(1)),
    ]);
    json::write_indent(out, &doc, 0);
    out.push(b'\n');
}

fn write_sarif(out: &mut Vec<u8>, all: &[Finding]) {
    let res: Vec<J> = all
        .iter()
        .map(|x| {
            let mut text =
                format!("Quantum-vulnerable {} ({}): ", x.algorithm, x.kind).into_bytes();
            text.extend_from_slice(&x.evidence);
            J::Obj(vec![
                ("level", J::Str(b"error".to_vec())),
                (
                    "locations",
                    J::Arr(vec![J::Obj(vec![(
                        "physicalLocation",
                        J::Obj(vec![
                            (
                                "artifactLocation",
                                J::Obj(vec![("uri", J::Str(x.file.clone()))]),
                            ),
                            ("region", J::Obj(vec![("startLine", J::Int(x.line as i64))])),
                        ]),
                    )])]),
                ),
                ("message", J::Obj(vec![("text", J::Str(text))])),
                (
                    "properties",
                    J::Obj(vec![
                        ("algorithm", J::Str(x.algorithm.as_bytes().to_vec())),
                        ("kind", J::Str(x.kind.as_bytes().to_vec())),
                    ]),
                ),
                (
                    "ruleId",
                    J::Str(format!("qv-{}", x.algorithm.to_lowercase()).into_bytes()),
                ),
            ])
        })
        .collect();
    let doc = J::Obj(vec![
        (
            "$schema",
            J::Str(b"https://json.schemastore.org/sarif-2.1.0.json".to_vec()),
        ),
        (
            "runs",
            J::Arr(vec![J::Obj(vec![
                (
                    "results",
                    if res.is_empty() { J::Null } else { J::Arr(res) },
                ),
                (
                    "tool",
                    J::Obj(vec![(
                        "driver",
                        J::Obj(vec![
                            (
                                "informationUri",
                                J::Str(b"https://github.com/Quattro-Labs/sqan".to_vec()),
                            ),
                            ("name", J::Str(b"sqan".to_vec())),
                            ("version", J::Str(VERSION.as_bytes().to_vec())),
                        ]),
                    )]),
                ),
            ])]),
        ),
        ("version", J::Str(b"2.1.0".to_vec())),
    ]);
    json::write_indent(out, &doc, 0);
}

fn workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 16)
}

/// Runs the scanner; returns the process exit code.
pub fn run(args: Vec<Vec<u8>>) -> i32 {
    if args.first().map(|a| a.as_slice()) == Some(b"iac") {
        return crate::iac::run(&args[1..]);
    }
    // per-file panics are reported as "skipped"; keep the default panic message off stderr
    std::panic::set_hook(Box::new(|_| {}));
    let mut o = Opts {
        format: b"text".to_vec(),
        baseline: Vec::new(),
        write_baseline: Vec::new(),
        fail: false,
        version: false,
        fail_any: false,
        no_evidence: false,
        max_files: 500000,
        max_bytes: 4 << 30,
    };
    let rest = match parse_flags(&mut o, args) {
        ParseEnd::Ok(r) => r,
        ParseEnd::Exit(c) => return c,
    };
    if !matches!(&o.format[..], b"text" | b"jsonl" | b"sarif" | b"cbom") {
        eprintln!(
            "sqan: unknown -format {:?} (use text, jsonl, sarif or cbom)",
            String::from_utf8_lossy(&o.format)
        );
        return 2;
    }
    if o.version {
        println!("sqan {VERSION}");
        return 0;
    }
    let root_b = match rest.first() {
        Some(r) if !r.is_empty() => r.clone(),
        _ => b".".to_vec(),
    };
    let root = fsx::path_from_bytes(&root_b);
    if !root.exists() {
        eprintln!("sqan: {}: no such file or directory", root.display());
        return 1;
    }
    let root_abs = fsx::abs(&root);
    let walked = fsx::walk(&root, &root_abs, o.max_files, o.max_bytes);
    let safe_root = fsx::real_path(&root_abs).unwrap_or_default();
    if walked.limit_hit {
        eprintln!("sqan: file/byte limit reached; results are partial");
    }
    let mut files: Vec<FileData> = walked
        .files
        .into_iter()
        .map(|(rel, p)| FileData::new(rel, p))
        .collect();
    let project_of = scan::projects(&files);
    for f in files.iter_mut() {
        f.project = project_of(&f.rel);
    }
    let nw = workers();
    // load
    {
        let slots: Vec<Mutex<&mut FileData>> = files.iter_mut().map(Mutex::new).collect();
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..nw {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= slots.len() {
                        break;
                    }
                    let mut f = slots[i].lock().unwrap();
                    if let Some(b) = fsx::safe_read(&f.path, &safe_root) {
                        scan::load(&mut f, &b);
                    }
                });
            }
        });
    }
    let ctx = Ctx::new(&files, o.no_evidence);
    // scan
    let results: Vec<Mutex<Vec<Finding>>> =
        (0..files.len()).map(|_| Mutex::new(Vec::new())).collect();
    {
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..nw {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= files.len() {
                        break;
                    }
                    let f = &files[i];
                    match catch_unwind(AssertUnwindSafe(|| ctx.scan_file(f))) {
                        Ok(fs) => *results[i].lock().unwrap_or_else(|e| e.into_inner()) = fs,
                        Err(_) => {
                            let mut e = b"sqan: skipped ".to_vec();
                            e.extend_from_slice(&clean(&f.rel));
                            e.extend_from_slice(b" (internal error)\n");
                            let _ = io::stderr().write_all(&e);
                        }
                    }
                });
            }
        });
    }
    let mut all: Vec<Finding> = results
        .into_iter()
        .flat_map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()))
        .collect();
    let wrapped = scan::wrapper_pass(&ctx, &all);
    all.extend(wrapped);
    all.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then(a.line.cmp(&b.line))
            .then(a.algorithm.cmp(b.algorithm))
    });
    for x in all.iter_mut() {
        x.fingerprint = fingerprint(x);
    }
    if !o.write_baseline.is_empty() {
        let mut buf = Vec::new();
        write_jsonl(&mut buf, &all);
        let p = fsx::path_from_bytes(&o.write_baseline);
        let r = std::fs::File::create(&p)
            .map_err(|e| path_err("open", &o.write_baseline, &e))
            .map(|mut fh| {
                let _ = fh.write_all(&buf);
            });
        if let Err(msg) = r {
            eprintln!("sqan: {msg}");
            return 1;
        }
        eprintln!(
            "sqan: wrote {} findings to {}",
            all.len(),
            String::from_utf8_lossy(&o.write_baseline)
        );
        return 0;
    }
    if !o.baseline.is_empty() {
        let p = fsx::path_from_bytes(&o.baseline);
        let data = std::fs::File::open(&p)
            .map_err(|e| path_err("open", &o.baseline, &e))
            .and_then(|mut fh| {
                let mut b = Vec::new();
                fh.read_to_end(&mut b)
                    .map(|_| b)
                    .map_err(|e| path_err("read", &o.baseline, &e))
            });
        let b = match data {
            Ok(b) => b,
            Err(msg) => {
                eprintln!("sqan: cannot read baseline: {msg}");
                return 1;
            }
        };
        let mut known: HashSet<Vec<u8>> = HashSet::new();
        for l in b.split(|&c| c == b'\n') {
            if let Some(fp) = json::baseline_fingerprint(l) {
                if !fp.is_empty() {
                    known.insert(fp);
                }
            }
        }
        let before = all.len();
        all.retain(|x| !known.contains(x.fingerprint.as_bytes()));
        eprintln!(
            "sqan: {} findings in baseline, {} new",
            before - all.len(),
            all.len()
        );
    }
    let mut out = Vec::new();
    match &o.format[..] {
        b"sarif" => write_sarif(&mut out, &all),
        b"cbom" => write_cbom(&mut out, &all),
        b"jsonl" => write_jsonl(&mut out, &all),
        _ => write_text(&mut out, &all),
    }
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(&out);
    let _ = lock.flush();
    if (o.fail_any || o.fail) && !all.is_empty() {
        return 3;
    }
    0
}
