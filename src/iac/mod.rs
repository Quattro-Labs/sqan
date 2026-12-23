//! `sqan iac <dir>`: finds crypto settings in infrastructure-as-code files (Terraform,
//! CloudFormation, Bicep/ARM, Kubernetes/Helm, Pulumi) and classifies each one. Reads files
//! only: no network, no cloud access, no credentials.

pub mod bicep;
pub mod cfn;
pub mod classify;
pub mod hcl;
pub mod jsonl;
pub mod k8s;
pub mod model;
pub mod providers;
pub mod pulumi;
pub mod rules;
pub mod tf;
pub mod yaml;

use crate::cli::VERSION;
use crate::fsx;
use crate::json::{self, J};
use classify::{HYBRID, NA, PQ, QV, UNKNOWN};
use model::{Finding, Res, MAX_FILE};
use std::collections::BTreeMap;
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;

const USAGE: &str = "Usage: sqan iac [flags] <dir>

Finds cryptographic settings in infrastructure-as-code files and classifies each one as qv,
pq-hybrid-with-classic, pq, not-applicable or unknown. Reads files only (no network, no cloud
access, no credentials). Formats: Terraform (.tf, auto-loaded .tfvars, local modules),
CloudFormation (YAML/JSON), Azure Bicep (.bicep, .bicepparam) and ARM JSON, Kubernetes
manifests and Helm charts, Pulumi (TypeScript/JavaScript, Python).

  -format string   text|jsonl|sarif|cbom (default \"text\")
  -fail            exit 3 if any qv or pq-hybrid-with-classic finding is reported
  -no-evidence     omit the value field from the output
  -write-baseline FILE   write all current findings to FILE (JSONL) and exit 0
  -baseline FILE         do not report findings listed in FILE (matched by fingerprint, not line)
";

struct Opts {
    format: String,
    fail: bool,
    no_evidence: bool,
    baseline: Option<String>,
    write_baseline: Option<String>,
    dir: Option<String>,
}

fn usage_err(msg: &str) -> i32 {
    eprintln!("{msg}");
    eprint!("{USAGE}");
    2
}

fn parse_args(args: &[Vec<u8>]) -> Result<Opts, i32> {
    let mut o = Opts {
        format: "text".into(),
        fail: false,
        no_evidence: false,
        baseline: None,
        write_baseline: None,
        dir: None,
    };
    let mut i = 0;
    while i < args.len() {
        let a = String::from_utf8_lossy(&args[i]).into_owned();
        i += 1;
        if a == "--" {
            if i < args.len() {
                o.dir = Some(String::from_utf8_lossy(&args[i]).into_owned());
            }
            break;
        }
        let Some(f) = a
            .strip_prefix("--")
            .or_else(|| a.strip_prefix('-'))
            .filter(|f| !f.is_empty())
        else {
            if o.dir.is_some() {
                return Err(usage_err(&format!("unexpected argument: {a}")));
            }
            o.dir = Some(a);
            continue;
        };
        let (name, inline) = match f.split_once('=') {
            Some((n, v)) => (n.to_string(), Some(v.to_string())),
            None => (f.to_string(), None),
        };
        match name.as_str() {
            "h" | "help" => {
                eprint!("{USAGE}");
                return Err(0);
            }
            "fail" | "no-evidence" => {
                let v = match inline.as_deref() {
                    None | Some("true") | Some("1") => true,
                    Some("false") | Some("0") => false,
                    Some(x) => {
                        return Err(usage_err(&format!(
                            "invalid boolean value {x:?} for -{name}"
                        )))
                    }
                };
                if name == "fail" {
                    o.fail = v
                } else {
                    o.no_evidence = v
                }
            }
            "baseline" | "write-baseline" => {
                let v = match inline {
                    Some(v) => v,
                    None if i < args.len() => {
                        i += 1;
                        String::from_utf8_lossy(&args[i - 1]).into_owned()
                    }
                    None => return Err(usage_err(&format!("flag needs an argument: -{name}"))),
                };
                if name == "baseline" {
                    o.baseline = Some(v)
                } else {
                    o.write_baseline = Some(v)
                }
            }
            "format" => {
                o.format = match inline {
                    Some(v) => v,
                    None if i < args.len() => {
                        i += 1;
                        String::from_utf8_lossy(&args[i - 1]).into_owned()
                    }
                    None => return Err(usage_err("flag needs an argument: -format")),
                }
            }
            _ => {
                return Err(usage_err(&format!(
                    "flag provided but not defined: -{name}"
                )))
            }
        }
    }
    if !matches!(o.format.as_str(), "text" | "jsonl" | "sarif" | "cbom") {
        return Err(usage_err(&format!("unknown -format {:?}", o.format)));
    }
    Ok(o)
}

fn ext_ok(rel: &str) -> bool {
    let b = rel.rsplit('/').next().unwrap_or(rel);
    [
        ".tf",
        ".tfvars",
        ".tfvars.json",
        ".yaml",
        ".yml",
        ".json",
        ".template",
        ".bicep",
        ".bicepparam",
        ".ts",
        ".js",
        ".mjs",
        ".cjs",
        ".py",
    ]
    .iter()
    .any(|e| b.ends_with(e))
        || b == "Chart.yaml"
        || b == ".terraform.lock.hcl"
}

/// Scans `files` (rel path, contents). `read` returns other files inside the root (Terraform file()).
pub fn scan_files(files: &[(String, Vec<u8>)], read: tf::Reader) -> Vec<Finding> {
    scan_files_opt(files, read, true)
}

/// `guard = false` lets internal panics through (used by tests to prove the parsers never panic).
pub fn scan_files_opt(files: &[(String, Vec<u8>)], read: tf::Reader, guard: bool) -> Vec<Finding> {
    let mut res: Vec<Res> = Vec::new();
    let guarded = |what: &str, f: &mut dyn FnMut() -> Vec<Res>| -> Vec<Res> {
        if !guard {
            return f();
        }
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(r) => r,
            Err(_) => {
                eprintln!("sqan: skipped {what} (internal error)");
                Vec::new()
            }
        }
    };
    // Terraform
    let tf_files: Vec<(String, Vec<u8>)> = files
        .iter()
        .filter(|(r, _)| r.ends_with(".tf") || tf::is_auto_tfvars(r))
        .cloned()
        .collect();
    if !tf_files.is_empty() {
        res.extend(guarded("Terraform files", &mut || {
            let mods = tf::load(&tf_files);
            tf::resources(&mods, read)
        }));
    }
    // Bicep
    let bicep_files: Vec<&(String, Vec<u8>)> = files
        .iter()
        .filter(|(r, _)| r.ends_with(".bicep") || r.ends_with(".bicepparam"))
        .collect();
    if !bicep_files.is_empty() {
        res.extend(guarded("Bicep files", &mut || {
            let m: BTreeMap<String, bicep::BFile> = bicep_files
                .iter()
                .map(|(r, d)| (r.clone(), bicep::parse(d)))
                .collect();
            bicep::resources(&m)
        }));
    }
    // Helm charts
    let charts: Vec<String> = files
        .iter()
        .filter_map(|(r, _)| r.strip_suffix("Chart.yaml").map(|d| d.to_string()))
        .collect();
    let chart_of = |rel: &str| -> Option<String> {
        charts
            .iter()
            .filter(|c| rel.starts_with(&format!("{c}templates/")))
            .max_by_key(|c| c.len())
            .cloned()
    };
    let mut templates: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
    for (r, d) in files {
        if (r.ends_with(".yaml") || r.ends_with(".yml")) && !r.ends_with("Chart.yaml") {
            if let Some(c) = chart_of(r) {
                templates.entry(c).or_default().push((r.clone(), d.clone()));
            }
        }
    }
    for c in &charts {
        let t = templates.get(c).cloned().unwrap_or_default();
        if t.is_empty() {
            continue;
        }
        let vals = files
            .iter()
            .find(|(r, _)| *r == format!("{c}values.yaml") || *r == format!("{c}values.yml"));
        res.extend(guarded(&format!("chart {c}"), &mut || {
            let docs = vals
                .map(|(r, d)| yaml::parse(d, &Rc::from(r.as_str())))
                .unwrap_or_default();
            k8s::helm_resources(docs.first(), &t)
        }));
    }
    // YAML / JSON / Pulumi files one by one
    for (r, d) in files {
        let file: Rc<str> = Rc::from(r.as_str());
        let base = r.rsplit('/').next().unwrap_or(r);
        let is_yaml = r.ends_with(".yaml") || r.ends_with(".yml");
        let is_json = r.ends_with(".json") && !r.ends_with(".tfvars.json");
        if (is_yaml && chart_of(r).is_none() && base != "Chart.yaml") || r.ends_with(".template") {
            res.extend(guarded(r, &mut || {
                let docs = if r.ends_with(".template")
                    && d.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'{')
                {
                    jsonl::parse(d, &file).map(|n| vec![n]).unwrap_or_default()
                } else {
                    yaml::parse(d, &file)
                };
                if docs.len() == 1 && cfn::is_cfn(&docs[0]) {
                    return cfn::cfn_resources(&docs[0], &file);
                }
                k8s::manifest_resources(&docs, &file, base.starts_with("values"))
            }));
        } else if is_json {
            res.extend(guarded(r, &mut || match jsonl::parse(d, &file) {
                Ok(n) if cfn::is_cfn(&n) => cfn::cfn_resources(&n, &file),
                Ok(n) if cfn::is_arm(&n) => cfn::arm_resources(&n, &file),
                _ => Vec::new(),
            }));
        } else if [".ts", ".js", ".mjs", ".cjs", ".py"]
            .iter()
            .any(|e| r.ends_with(e))
            && pulumi::is_pulumi(d)
        {
            let py = r.ends_with(".py");
            res.extend(guarded(r, &mut || pulumi::resources(d, &file, py)));
        }
    }
    let provs = if tf_files.is_empty() {
        providers::Providers::default()
    } else {
        let pf: Vec<(String, Vec<u8>)> = files
            .iter()
            .filter(|(r, _)| {
                r.ends_with(".tf") || r.rsplit('/').next() == Some(".terraform.lock.hcl")
            })
            .cloned()
            .collect();
        providers::Providers::load(&pf)
    };
    let mut out = Vec::new();
    for r in &res {
        let mut f = Vec::new();
        if !guard {
            rules::classify(r, &mut f);
        } else if catch_unwind(AssertUnwindSafe(|| rules::classify(r, &mut f))).is_err() {
            eprintln!("sqan: skipped {} in {} (internal error)", r.name, r.file);
            continue;
        }
        if r.fe == model::Fe::Terraform {
            for x in f.iter_mut() {
                provs.annotate(x, &r.typ, &r.file);
            }
        }
        out.extend(f);
    }
    // one finding per place and class: a value set once (a variable default, a module default,
    // a values.yaml entry) and used by several resources is reported once, naming all of them
    out.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then(a.line.cmp(&b.line))
            .then(a.class.cmp(b.class))
            .then(a.resource.cmp(&b.resource))
            .then(a.attribute.cmp(&b.attribute))
    });
    let mut merged: Vec<Finding> = Vec::new();
    for x in out {
        match merged.last_mut() {
            Some(m) if m.file == x.file && m.line == x.line && m.class == x.class => {
                for (have, add) in [
                    (&mut m.resource, &x.resource),
                    (&mut m.attribute, &x.attribute),
                ] {
                    if !have.split(", ").any(|h| h == add) {
                        have.push_str(", ");
                        have.push_str(add);
                    }
                }
            }
            _ => merged.push(x),
        }
    }
    merged
}

/// Stable across line shifts: file, resource, attribute, value and class (not the line number).
fn fingerprint(x: &Finding) -> String {
    let key = format!(
        "{}|{}|{}|{}|{}",
        x.file, x.resource, x.attribute, x.value, x.class
    );
    crate::sha256::sha256(key.as_bytes())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn baseline_fps(data: &[u8]) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    for line in data.split(|&c| c == b'\n') {
        let l = String::from_utf8_lossy(line);
        if let Some(i) = l.find("\"fingerprint\":\"") {
            let rest = &l[i + 15..];
            if let Some(j) = rest.find('"') {
                let fp = &rest[..j];
                if fp.len() == 16 && fp.bytes().all(|c| c.is_ascii_hexdigit()) {
                    set.insert(fp.to_string());
                }
            }
        }
    }
    set
}

fn write_jsonl(out: &mut Vec<u8>, all: &[Finding], no_ev: bool) {
    for x in all {
        out.extend_from_slice(b"{\"file\":");
        json::write_str(out, x.file.as_bytes());
        out.extend_from_slice(format!(",\"line\":{}", x.line).as_bytes());
        for (k, v) in [
            ("resource", x.resource.as_str()),
            ("attribute", &x.attribute),
            ("value", if no_ev { "" } else { &x.value }),
            ("class", x.class),
        ] {
            out.extend_from_slice(format!(",\"{k}\":").as_bytes());
            json::write_str(out, v.as_bytes());
        }
        out.extend_from_slice(b",\"algorithm\":");
        match x.algorithm {
            Some(a) => json::write_str(out, a.as_bytes()),
            None => out.extend_from_slice(b"null"),
        }
        let fp = fingerprint(x);
        for (k, v) in [
            ("kind", x.kind),
            ("reason", &x.reason),
            ("source_url", &x.source_url),
            ("provider", &x.provider),
            ("fingerprint", &fp),
        ] {
            out.extend_from_slice(format!(",\"{k}\":").as_bytes());
            json::write_str(out, v.as_bytes());
        }
        out.extend_from_slice(b"}\n");
    }
}

const CLASSES: [&str; 5] = [QV, HYBRID, PQ, NA, UNKNOWN];

fn write_text(out: &mut Vec<u8>, all: &[Finding], no_ev: bool) {
    for x in all {
        let val = if no_ev || x.value.is_empty() {
            String::new()
        } else {
            format!(" = {}", x.value)
        };
        out.extend_from_slice(
            format!(
                "{}:{}  {:<22} {} {}{}  ({})\n",
                x.file, x.line, x.class, x.resource, x.attribute, val, x.kind
            )
            .as_bytes(),
        );
    }
    out.extend_from_slice(format!("\n{} IaC crypto findings", all.len()).as_bytes());
    for c in CLASSES {
        let n = all.iter().filter(|x| x.class == c).count();
        if n > 0 {
            out.extend_from_slice(format!(" | {c}: {n}").as_bytes());
        }
    }
    out.push(b'\n');
}

fn s(v: &str) -> J {
    J::Str(v.as_bytes().to_vec())
}

fn write_sarif(out: &mut Vec<u8>, all: &[Finding], no_ev: bool) {
    let res: Vec<J> = all
        .iter()
        .map(|x| {
            let level = match x.class {
                QV => "error",
                HYBRID => "warning",
                UNKNOWN => "note",
                _ => "none",
            };
            J::Obj(vec![
                ("level", s(level)),
                (
                    "locations",
                    J::Arr(vec![J::Obj(vec![(
                        "physicalLocation",
                        J::Obj(vec![
                            ("artifactLocation", J::Obj(vec![("uri", s(&x.file))])),
                            ("region", J::Obj(vec![("startLine", J::Int(x.line as i64))])),
                        ]),
                    )])]),
                ),
                (
                    "message",
                    J::Obj(vec![(
                        "text",
                        s(&format!(
                            "{} {} {}: {}",
                            x.resource, x.attribute, x.class, x.reason
                        )),
                    )]),
                ),
                (
                    "properties",
                    J::Obj(vec![
                        ("algorithm", x.algorithm.map(s).unwrap_or(J::Null)),
                        ("attribute", s(&x.attribute)),
                        ("class", s(x.class)),
                        ("kind", s(x.kind)),
                        ("provider", s(&x.provider)),
                        ("resource", s(&x.resource)),
                        ("source_url", s(&x.source_url)),
                        ("value", s(if no_ev { "" } else { &x.value })),
                    ]),
                ),
                ("ruleId", s(&format!("qv-iac-{}", x.class))),
            ])
        })
        .collect();
    let doc = J::Obj(vec![
        (
            "$schema",
            s("https://json.schemastore.org/sarif-2.1.0.json"),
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
                            ("informationUri", s("https://github.com/Quattro-Labs/sqan")),
                            ("name", s("sqan")),
                            ("version", s(VERSION)),
                        ]),
                    )]),
                ),
            ])]),
        ),
        ("version", s("2.1.0")),
    ]);
    json::write_indent(out, &doc, 0);
    out.push(b'\n');
}

fn write_cbom(out: &mut Vec<u8>, all: &[Finding], no_ev: bool) {
    let comps: Vec<J> = all
        .iter()
        .map(|x| {
            let prop = |n: &'static str, v: &str| J::Obj(vec![("name", s(n)), ("value", s(v))]);
            let asset = if x.attribute.to_ascii_lowercase().contains("polic")
                || x.attribute.contains("protocol")
                || x.attribute.contains("curve")
                || x.attribute.contains("tls")
            {
                "protocol"
            } else {
                "related-crypto-material"
            };
            J::Obj(vec![
                (
                    "bom-ref",
                    s(&format!("sqan:iac:{}:{}:{}", x.file, x.line, x.attribute)),
                ),
                ("cryptoProperties", J::Obj(vec![("assetType", s(asset))])),
                (
                    "evidence",
                    J::Obj(vec![(
                        "occurrences",
                        J::Arr(vec![J::Obj(vec![
                            ("line", J::Int(x.line as i64)),
                            ("location", s(&x.file)),
                        ])]),
                    )]),
                ),
                ("name", s(&format!("{} {}", x.resource, x.attribute))),
                (
                    "properties",
                    J::Arr(vec![
                        prop("sqan:algorithm", x.algorithm.unwrap_or("")),
                        prop("sqan:class", x.class),
                        prop("sqan:kind", x.kind),
                        prop("sqan:provider", &x.provider),
                        prop("sqan:reason", &x.reason),
                        prop("sqan:source_url", &x.source_url),
                        prop("sqan:value", if no_ev { "" } else { &x.value }),
                    ]),
                ),
                ("type", s("cryptographic-asset")),
            ])
        })
        .collect();
    let doc = J::Obj(vec![
        ("bomFormat", s("CycloneDX")),
        ("components", J::Arr(comps)),
        (
            "metadata",
            J::Obj(vec![(
                "tools",
                J::Obj(vec![(
                    "components",
                    J::Arr(vec![J::Obj(vec![
                        ("name", s("sqan")),
                        ("type", s("application")),
                        ("version", s(VERSION)),
                    ])]),
                )]),
            )]),
        ),
        ("specVersion", s("1.6")),
        ("version", J::Int(1)),
    ]);
    json::write_indent(out, &doc, 0);
    out.push(b'\n');
}

/// `sqan iac ...`; args are the arguments after `iac`. Returns the exit code.
pub fn run(args: &[Vec<u8>]) -> i32 {
    let o = match parse_args(args) {
        Ok(o) => o,
        Err(c) => return c,
    };
    std::panic::set_hook(Box::new(|_| {}));
    let root_s = o.dir.clone().unwrap_or_else(|| ".".into());
    let root = std::path::PathBuf::from(&root_s);
    if !root.is_dir() {
        eprintln!("sqan: {root_s}: not a directory");
        return 1;
    }
    let root_abs = fsx::abs(&root);
    let safe_root = fsx::real_path(&root_abs).unwrap_or_default();
    let walked = fsx::walk(&root, &root_abs, 500_000, 4 << 30);
    if walked.limit_hit {
        eprintln!("sqan: file/byte limit reached; results are partial");
    }
    let mut files = Vec::new();
    for (rel, p) in walked.files {
        let rel = String::from_utf8_lossy(&rel).into_owned();
        if !ext_ok(&rel) {
            continue;
        }
        if let Some(b) = fsx::safe_read(&p, &safe_root) {
            if b.len() <= MAX_FILE {
                files.push((rel, b));
            }
        }
    }
    let read = |rel: &str| -> Option<String> {
        let p = root_abs.join(rel);
        let b = fsx::safe_read(&p, &safe_root)?;
        if b.len() > MAX_FILE {
            return None;
        }
        Some(String::from_utf8_lossy(&b).into_owned())
    };
    let mut all = scan_files(&files, &read);
    if let Some(wb) = &o.write_baseline {
        let mut out = Vec::new();
        write_jsonl(&mut out, &all, false);
        if let Err(e) = std::fs::write(wb, &out) {
            eprintln!("sqan: cannot write baseline {wb}: {e}");
            return 1;
        }
        eprintln!("sqan: wrote {} IaC findings to {wb}", all.len());
        return 0;
    }
    if let Some(b) = &o.baseline {
        let data = match std::fs::read(b) {
            Ok(d) if d.len() <= 64 << 20 => d,
            Ok(_) => {
                eprintln!("sqan: baseline {b} is larger than 64 MiB");
                return 1;
            }
            Err(e) => {
                eprintln!("sqan: cannot read baseline {b}: {e}");
                return 1;
            }
        };
        let known = baseline_fps(&data);
        let before = all.len();
        all.retain(|x| !known.contains(&fingerprint(x)));
        eprintln!(
            "sqan: {} IaC findings in baseline, {} new",
            before - all.len(),
            all.len()
        );
    }
    let mut out = Vec::new();
    match o.format.as_str() {
        "jsonl" => write_jsonl(&mut out, &all, o.no_evidence),
        "sarif" => write_sarif(&mut out, &all, o.no_evidence),
        "cbom" => write_cbom(&mut out, &all, o.no_evidence),
        _ => write_text(&mut out, &all, o.no_evidence),
    }
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(&out);
    let _ = lock.flush();
    if o.fail && all.iter().any(|x| x.class == QV || x.class == HYBRID) {
        return 3;
    }
    0
}
