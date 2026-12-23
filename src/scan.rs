//! Detection logic for code mode: per-language rules, wrapper tracking, config and key-file parsing.

use crate::gostr::*;
use crate::pem;
use crate::rx::{quote_meta, re, split, submatch, submatch_all};
use regex::bytes::Regex;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex, OnceLock, PoisonError};

#[derive(Clone, Debug)]
pub struct Finding {
    pub file: Vec<u8>,
    pub line: usize,
    pub algorithm: &'static str,
    pub kind: &'static str,
    pub evidence: Vec<u8>,
    pub fingerprint: String,
}

// ---------- token classification ----------

static PQ_TOK: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)mlkem|ml-kem|kyber|ml-dsa|mldsa|slh-dsa|sphincs|sntrup|falcon|dilithium|frodo|hqc")
});

static STRONG_TOK: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (r"(?i)^(rs|ps)(256|384|512)$", "RSA"),
        (r"(?i)^es(256|384|512|256k)$", "EC"),
        (r"(?i)^eddsa$", "ED"),
        (r"(?i)^(sha\d+|md5|none)with(rsa|rsaandmgf1|rsa/pss)$", "RSA"),
        (r"(?i)^(sha\d+|none)with(ecdsa|plain-ecdsa|cvc-ecdsa)$", "EC"),
        (r"(?i)^(sha\d+|none)withdsa$", "DSA"),
        (r"(?i)^rsa/", "RSA"),
        (r"(?i)^rsa-(oaep|pss|sha\d*)", "RSA"),
        (r"(?i)^rsa[_+:-]?(pss|pkcs1|oaep)?[_+-]?(sha\d+)?$", "RSA"),
        (r"(?i)^rsa:\d+$", "RSA"),
        (r"(?i)^rsa_?(1024|2048|3072|4096)$", "RSA"),
        (r"(?i)^rsa_(pss_rsae|pss_pss|pkcs1)_sha\d+$", "RSA"),
        (r"(?i)^ecdsa[_+-]", "EC"),
        (r"(?i)^ecc_(nist_)?(p|secg_p)\d+(k1)?$", "EC"),
        (r"(?i)^(secp\d+[rk]1|prime\d+v1|p-?(256|384|521)|nistp(256|384|521)|brainpoolp\d+r1(tls13)?)$", "EC"),
        (r"(?i)^ecdh-sha2-nistp\d+$", "EC"),
        (r"(?i)^ecdsa-sha2-nistp\d+(-cert-v01@openssh\.com)?$", "EC"),
        (r"(?i)^(ssh-rsa|rsa-sha2-(256|512))(-cert-v01@openssh\.com)?$", "RSA"),
        (r"(?i)^ssh-dss$", "DSA"),
        (r"(?i)^(ssh-ed25519|ssh-ed448)(-cert-v01@openssh\.com)?$", "ED"),
        (r"(?i)^(curve25519-sha256(@libssh\.org)?|curve448-sha512)$", "ED"),
        (r"(?i)^diffie-hellman-group[\w-]+$", "DH"),
        (r"(?i)^ffdhe\d+$", "DH"),
        (r"(?i)^(x25519|x448|ed25519|ed448)$", "ED"),
        (r"(?i)^(ecdh|ecdsa|ecdhe)$", "EC"),
        (r"(?i)^id-ecdh$", "EC"),
        (r"(?i)^(ec(256|384)|curvep(256|384|521))$", "EC"),
    ]
    .iter()
    .map(|(p, f)| (re(p), *f))
    .collect()
});

fn weak_tok(t: &[u8]) -> Option<&'static str> {
    Some(match t {
        b"rsa" => "RSA",
        b"ec" => "EC",
        b"dsa" => "DSA",
        b"dh" => "DH",
        b"xdh" => "ED",
        b"x25519" => "ED",
        b"ed25519" => "ED",
        b"ed448" => "ED",
        b"x448" => "ED",
        b"ecdh" => "EC",
        b"ecdsa" => "EC",
        b"ecc" => "EC",
        b"rsassa-pss" => "RSA",
        b"rsa-pss" => "RSA",
        _ => return None,
    })
}

pub fn classify(tok: &[u8], weak_ok: bool) -> &'static str {
    let t = trim_set(tok, b" \t\"'`;,()[]{}");
    if t.is_empty() || PQ_TOK.is_match(t) {
        return "";
    }
    for (r, fam) in STRONG_TOK.iter() {
        if r.is_match(t) {
            return fam;
        }
    }
    if weak_ok {
        if let Some(f) = weak_tok(&lower(t)) {
            return f;
        }
    }
    ""
}

static SPLIT_TOK: LazyLock<Regex> = LazyLock::new(|| re(r#"[\s:,;|"'\[\]{}()=]+"#));
static DH_PARAM: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^\s*(ssl_dhparam|SSLOpenSSLConfCmd\s+DHParameters|ssl-dh-param-file|tune\.ssl\.default-dh-param|dhparam|dh_params?)\b\s*[:=]?\s*\S",
    )
});
static SUITE_BULK: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)(AES|CHACHA20|CAMELLIA|3DES|DES-CBC3|ARIA|RC4|SEED)"));
static SUITE_MAC: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)(SHA\d*$|POLY1305$|SHA\d*_?$)"));

/// cipherFams: key exchange and authentication families of an OpenSSL/IANA TLS 1.2 cipher suite name.
pub fn cipher_fams(t: &[u8]) -> Vec<&'static str> {
    let u = upper(trim_set(t, b" \t\"'`;,()[]{}!+"));
    if !SUITE_BULK.is_match(&u)
        || !SUITE_MAC.is_match(&u)
        || u.starts_with(b"TLS_AES")
        || u.starts_with(b"TLS_CHACHA20")
        || u.starts_with(b"TLS_SM4")
    {
        return Vec::new();
    }
    let u0: &[u8] = u.strip_prefix(b"TLS_").unwrap_or(&u);
    let u: Vec<u8> = u0
        .iter()
        .map(|&c| if c == b'_' { b'-' } else { c })
        .collect();
    let mut out = Vec::new();
    if u.starts_with(b"ECDHE-") || u.starts_with(b"ECDH-") {
        out.push("EC");
    } else if u.starts_with(b"DHE-") || u.starts_with(b"DH-") || u.starts_with(b"EDH-") {
        out.push("DH");
    }
    if contains(&u, b"-RSA-") || u.starts_with(b"RSA-") {
        out.push("RSA");
    } else if contains(&u, b"ECDSA") {
        out.push("EC");
    } else if contains(&u, b"-DSS-") {
        out.push("DSA");
    } else if out.is_empty() && !u.starts_with(b"PSK") && !u.starts_with(b"SRP") {
        out.push("RSA"); // no key exchange prefix: RSA key transport
    }
    out
}

pub fn classify_list(s: &[u8], weak_ok: bool) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for t in split(&SPLIT_TOK, s) {
        let mut fs = cipher_fams(t);
        let f = classify(t, weak_ok);
        if !f.is_empty() {
            fs.push(f);
        }
        for f in fs {
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
    out
}

// ---------- file handling ----------

fn code_ext(e: &[u8]) -> &'static str {
    match e {
        b".py" => "py",
        b".js" | b".mjs" | b".cjs" | b".ts" | b".mts" | b".cts" | b".tsx" | b".jsx" => "js",
        b".go" => "go",
        b".java" | b".kt" | b".kts" | b".scala" => "java",
        b".c" | b".h" | b".cc" | b".cpp" | b".cxx" | b".hpp" | b".hh" | b".hxx" => "c",
        b".rs" => "rs",
        b".cs" => "cs",
        b".php" => "php",
        b".rb" => "rb",
        b".swift" => "swift",
        _ => "",
    }
}
fn cfg_ext(e: &[u8]) -> bool {
    matches!(
        e,
        b".conf"
            | b".cnf"
            | b".cfg"
            | b".ini"
            | b".yaml"
            | b".yml"
            | b".toml"
            | b".json"
            | b".properties"
            | b".tf"
            | b".hcl"
            | b".env"
            | b".xml"
            | b".config"
    )
}
fn script_ext(e: &[u8]) -> bool {
    matches!(e, b".sh" | b".bash" | b".zsh" | b".ps1" | b".mk")
}
fn key_ext(e: &[u8]) -> bool {
    matches!(e, b".pem" | b".crt" | b".cer" | b".key" | b".pub" | b".csr")
}

pub static MANIFEST: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^(requirements.*\.txt|pyproject\.toml|package(-lock)?\.json|go\.(mod|sum)|pom\.xml|build\.gradle(\.kts)?|cargo\.(toml|lock)|cmakelists\.txt|makefile|gemfile(\.lock)?|composer\.(json|lock)|.*\.csproj|tsconfig\.json)$",
    )
});
static MAKEFILE: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)^(gnu)?makefile$"));
static TEST_PATH: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(^|/)(tests?|spec|__tests__|testdata|fixtures?)(/|$)|_test\.go$|\.(test|spec)\.[jt]sx?$|(^|/)test_[^/]*\.py$|_test\.py$|Tests?\.(java|kt|cs)$|(^|/)src/test/",
    )
});
static NO_CFG_NAME: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^(sshd?_config|.*\.conf|(docker|container)file(\..+)?|.*\.dockerfile|.*\.service|caddyfile)$",
    )
});

// ---------- comment stripping ----------

/// stripComments returns lines with comments blanked (keeps line numbers). Handles //, /* */, #, and Python docstrings.
pub fn strip_comments(lines: &[Vec<u8>], lang: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(lines.len());
    let mut in_block = false;
    let mut in_doc: Option<[u8; 3]> = None;
    let hash = matches!(lang, "py" | "rb" | "cfg" | "sh" | "php");
    let slash = !matches!(lang, "py" | "rb" | "sh" | "cfg");
    for l in lines {
        let mut b: Vec<u8> = Vec::with_capacity(l.len());
        let mut in_str = 0u8;
        let mut j = 0usize;
        while j < l.len() {
            let c = l[j];
            if let Some(d) = in_doc {
                if l[j..].starts_with(&d) {
                    in_doc = None;
                    j += 2;
                }
                j += 1;
                continue;
            }
            if in_block {
                if l[j..].starts_with(b"*/") {
                    in_block = false;
                    j += 1;
                }
                j += 1;
                continue;
            }
            if in_str != 0 {
                b.push(c);
                if c == b'\\' && j + 1 < l.len() {
                    b.push(l[j + 1]);
                    j += 1;
                } else if c == in_str {
                    in_str = 0;
                }
                j += 1;
                continue;
            }
            if lang == "py" && (l[j..].starts_with(b"\"\"\"") || l[j..].starts_with(b"'''")) {
                // docstring if it starts the statement
                if trim_space(&b).is_empty() {
                    let q = [l[j], l[j + 1], l[j + 2]];
                    if let Some(k) = find(&l[j + 3..], &q) {
                        j += 3 + k + 2;
                        j += 1;
                        continue;
                    }
                    in_doc = Some(q);
                    j += 2;
                    j += 1;
                    continue;
                }
            }
            if slash && l[j..].starts_with(b"//") && !(j > 0 && l[j - 1] == b':') {
                break;
            }
            if slash && l[j..].starts_with(b"/*") {
                in_block = true;
                j += 1;
                j += 1;
                continue;
            }
            if hash
                && c == b'#'
                && (lang != "cfg" || j == 0 || l[j - 1] == b' ' || l[j - 1] == b'\t')
            {
                break;
            }
            if lang == "cfg" && c == b';' && trim_space(&b).is_empty() {
                break;
            }
            if (c == b'"' || c == b'\'' || c == b'`') && (lang != "rs" || c != b'\'') {
                in_str = c;
            }
            b.push(c);
            j += 1;
        }
        out.push(b);
    }
    out
}

static STR_LIT: LazyLock<Regex> =
    LazyLock::new(|| re(r#""((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|`([^`]*)`"#));

pub fn literals(line: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for c in STR_LIT.captures_iter(line) {
        let mut s = Vec::new();
        for i in 1..=3 {
            if let Some(m) = c.get(i) {
                s.extend_from_slice(m.as_bytes());
            }
        }
        out.push(s);
    }
    out
}

// ---------- API rules (code) ----------

pub struct Rule {
    pub langs: &'static str,
    pub src: &'static str,
    pub re: Regex,
    pub fam: &'static str,
}

const RULES: &[(&str, &str, &str)] = &[
    // Python: cryptography, pycryptodome, paramiko, PyNaCl, ecdsa, rsa
    (
        "py",
        r"\brsa\.(generate_private_key|RSAPrivateKey|RSAPublicKey|RSAPublicNumbers|RSAPrivateNumbers)\b",
        "RSA",
    ),
    (
        "py",
        r"\bec\.(generate_private_key|derive_private_key|ECDH|ECDSA|EllipticCurvePublicKey|SECP\w+|BrainpoolP\w+)\b",
        "EC",
    ),
    (
        "py",
        r"\b(ed25519|ed448)\.(Ed25519|Ed448)(PrivateKey|PublicKey)\b|\bEd(25519|448)(PrivateKey|PublicKey)\.(generate|from_)",
        "ED",
    ),
    (
        "py",
        r"\b(x25519|x448)\.(X25519|X448)(PrivateKey|PublicKey)\b|\bX(25519|448)(PrivateKey|PublicKey)\.(generate|from_)",
        "ED",
    ),
    (
        "py",
        r"\bdsa\.(generate_private_key|generate_parameters)\b",
        "DSA",
    ),
    (
        "py",
        r"\bdh\.(generate_parameters|DHParameterNumbers)\b",
        "DH",
    ),
    (
        "py",
        r"\bRSA\.(generate|import_key|importKey|construct)\b|\bPKCS1_(OAEP|v1_5)\.new\b|\bpss\.new\b",
        "RSA",
    ),
    (
        "py",
        r"\bECC\.(generate|import_key|construct)\b|\bDSS\.new\b",
        "EC",
    ),
    (
        "py",
        r"\bparamiko\.RSAKey\b|\bRSAKey\.(generate|from_private_key)",
        "RSA",
    ),
    (
        "py",
        r"\bparamiko\.ECDSAKey\b|\bECDSAKey\.(generate|from_private_key)",
        "EC",
    ),
    (
        "py",
        r"\bparamiko\.Ed25519Key\b|\bEd25519Key\.(from_private_key)",
        "ED",
    ),
    (
        "py",
        r"\bnacl\.signing\.SigningKey\b|\bSigningKey\.generate\(\)",
        "ED",
    ),
    (
        "py",
        r"\bPrivateKey\.generate\(\)|\bnacl\.public\.(PrivateKey|Box)\b",
        "ED",
    ),
    // JS / TS: node crypto, webcrypto, jsonwebtoken, jose, node-forge, elliptic, tweetnacl
    ("js", r#"generateKeyPair(?:Sync)?\(\s*['"]([\w-]+)['"]"#, ""),
    ("js", r"\bcreateECDH\(", "EC"),
    (
        "js",
        r"\bcreateDiffieHellman(Group)?\(|\bgetDiffieHellman\(",
        "DH",
    ),
    (
        "js",
        r"\b(publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\(",
        "RSA",
    ),
    (
        "js",
        r"\bforge\.pki\.rsa\b|\bpki\.rsa\.generateKeyPair\b|\bforge\.pki\.(privateKeyFromPem|publicKeyFromPem)\b",
        "RSA",
    ),
    ("js", r"\bforge\.pki\.ed25519\b", "ED"),
    ("js", r#"new\s+(EC|ec)\(\s*['"](\w+)['"]"#, "EC"),
    ("js", r"\bnacl\.(sign|box)\b", "ED"),
    (
        "js",
        r#"name:\s*['"](RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519)['"]"#,
        "",
    ),
    // Go
    (
        "go",
        r"\brsa\.(GenerateKey|GenerateMultiPrimeKey|SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS|EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15)\b",
        "RSA",
    ),
    (
        "go",
        r"\bx509\.(ParsePKCS1PrivateKey|ParsePKCS1PublicKey|MarshalPKCS1PrivateKey|MarshalPKCS1PublicKey)\b",
        "RSA",
    ),
    (
        "go",
        r"\bx509\.(ParseECPrivateKey|MarshalECPrivateKey)\b",
        "EC",
    ),
    (
        "go",
        r"\becdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\b|\belliptic\.P(224|256|384|521)\(\)|\becdh\.P(256|384|521)\(\)",
        "EC",
    ),
    (
        "go",
        r"\becdh\.X25519\(\)|\bcurve25519\.(X25519|ScalarMult|ScalarBaseMult)\b|\bed25519\.(GenerateKey|Sign|Verify|NewKeyFromSeed)\b",
        "ED",
    ),
    ("go", r"\btls\.(CurveP256|CurveP384|CurveP521)\b", "EC"),
    ("go", r"\btls\.X25519\b", "ED"),
    ("go", r"\bjwt\.SigningMethod(RS|PS)(256|384|512)\b", "RSA"),
    ("go", r"\bjwt\.SigningMethodES(256|384|512)\b", "EC"),
    ("go", r"\bjwt\.SigningMethodEdDSA\b", "ED"),
    (
        "go",
        r"\bdsa\.(GenerateKey|GenerateParameters|Sign)\b",
        "DSA",
    ),
    // Java / Kotlin: JCA, Bouncy Castle, jjwt, nimbus
    (
        "java",
        r#"\b(KeyPairGenerator|KeyFactory|Signature|KeyAgreement|Cipher)\.getInstance\(\s*"([^"]+)""#,
        "",
    ),
    (
        "java",
        r"\b(KeyPairGenerator|KeyFactory|Signature|KeyAgreement|Cipher)\.getInstance\(\s*([A-Za-z_][\w.]*)",
        "@const",
    ),
    ("java", r#"new\s+ECGenParameterSpec\(\s*"([^"]+)""#, ""),
    (
        "java",
        r"\b(RSAKeyPairGenerator|RSAEngine|RSADigestSigner|RSAKeyGenerationParameters|OAEPEncoding|PSSSigner)\b",
        "RSA",
    ),
    (
        "java",
        r"\b(ECKeyPairGenerator|ECDSASigner|ECDHBasicAgreement|ECDHCBasicAgreement)\b",
        "EC",
    ),
    (
        "java",
        r"\b(Ed25519KeyPairGenerator|Ed25519Signer|Ed448Signer|X25519Agreement|X25519KeyPairGenerator)\b",
        "ED",
    ),
    (
        "java",
        r"\bJwts\.SIG\.(RS|PS)(256|384|512)\b|\bSignatureAlgorithm\.(RS|PS)(256|384|512)\b|\bJWSAlgorithm\.(RS|PS)(256|384|512)\b|\bRSASSASigner\b",
        "RSA",
    ),
    (
        "java",
        r"\bJwts\.SIG\.ES(256|384|512)\b|\bSignatureAlgorithm\.ES(256|384|512)\b|\bJWSAlgorithm\.ES(256|384|512)\b|\bECDSASigner\b",
        "EC",
    ),
    (
        "java",
        r"\bJwts\.SIG\.EdDSA\b|\bJWSAlgorithm\.EdDSA\b",
        "ED",
    ),
    // C / C++: OpenSSL
    (
        "c",
        r"\bEVP_PKEY_(RSA|RSA_PSS|EC|DH|DHX|DSA|ED25519|ED448|X25519|X448|SM2)\b",
        "",
    ),
    ("c", r#"\bEVP_PKEY_Q_keygen\([^,]*,[^,]*,\s*"([^"]+)""#, ""),
    (
        "c",
        r#"\bEVP_PKEY_CTX_new_from_name\([^,]*,\s*"([^"]+)""#,
        "",
    ),
    (
        "c",
        r"\b(RSA_new|RSA_generate_key(_ex)?|RSA_public_encrypt|RSA_private_decrypt|RSA_sign|RSA_verify|PEM_read_bio_RSA\w*|EVP_PKEY_get1_RSA|EVP_PKEY_assign_RSA|EVP_RSA_gen)\b",
        "RSA",
    ),
    (
        "c",
        r"\b(EC_KEY_new_by_curve_name|EC_KEY_generate_key|ECDSA_(do_)?sign|ECDSA_verify|ECDH_compute_key|EVP_EC_gen|EC_GROUP_new_by_curve_name)\b|\bNID_(X9_62_prime\d+v1|secp\d+[rk]1)\b",
        "EC",
    ),
    (
        "c",
        r"\b(DH_new|DH_generate_key|DH_compute_key|DH_generate_parameters_ex)\b",
        "DH",
    ),
    (
        "c",
        r"\b(DSA_new|DSA_generate_key|DSA_sign|DSA_generate_parameters_ex)\b",
        "DSA",
    ),
    (
        "c",
        r#"\bSSL_(CTX_)?set1_(groups|curves|sigalgs|client_sigalgs)_list\(\s*\w+\s*,\s*"([^"]+)""#,
        "@list",
    ),
    (
        "c",
        r#"\bSSL_(CTX_)?set_cipher_list\(\s*\w+\s*,\s*"([^"]+)""#,
        "@list",
    ),
    // Rust: rsa, p256/p384/k256, ed25519-dalek, x25519-dalek, ring, rustls
    (
        "rs",
        r"\b(RsaPrivateKey|RsaPublicKey)::(new|from_\w+)|\bPkcs1v15(Encrypt|Sign)\b|\bOaep::new|\brsa::pss\b",
        "RSA",
    ),
    (
        "rs",
        r"\b(EcdsaKeyPair|EcdsaSigningAlgorithm)\b|\bsignature::ECDSA_P\d+\w*|\bagreement::ECDH_P\d+\b",
        "EC",
    ),
    ("rs", r"\bsignature::RSA_\w+|\bRsaKeyPair\b", "RSA"),
    (
        "rs",
        r"\bagreement::X25519\b|\bEd25519KeyPair\b|\bsignature::ED25519\b",
        "ED",
    ),
    ("rs", r"\bkx_group::(X25519|X448)\b", "ED"),
    ("rs", r"\bkx_group::SECP\d+R1\b", "EC"),
    // C#
    (
        "cs",
        r"\bRSA\.Create\(|\bnew\s+RSACryptoServiceProvider\b|\bRSA(Cng|OpenSsl)\b|\bRSAEncryptionPadding\b|\bRSASignaturePadding\b",
        "RSA",
    ),
    (
        "cs",
        r"\bECDsa\.Create\(|\bECDiffieHellman\.Create\(|\bECDsa(Cng|OpenSsl)\b|\bECCurve\.NamedCurves\.\w+",
        "EC",
    ),
    ("cs", r"\bDSA\.Create\(", "DSA"),
    (
        "cs",
        r"\bSecurityAlgorithms\.(RsaSha\d+|RsaSsaPssSha\d+)\b",
        "RSA",
    ),
    ("cs", r"\bSecurityAlgorithms\.EcdsaSha\d+\b", "EC"),
    // PHP
    (
        "php",
        r"\bOPENSSL_KEYTYPE_RSA\b|\bopenssl_(public_encrypt|private_decrypt|private_encrypt|public_decrypt)\(",
        "RSA",
    ),
    ("php", r"\bOPENSSL_KEYTYPE_EC\b", "EC"),
    ("php", r"\bOPENSSL_KEYTYPE_(DH)\b", "DH"),
    ("php", r"\bOPENSSL_KEYTYPE_(DSA)\b", "DSA"),
    (
        "php",
        r"\bsodium_crypto_(sign|box|kx|scalarmult)\w*\(",
        "ED",
    ),
    // Ruby
    ("rb", r"\bOpenSSL::PKey::RSA\b", "RSA"),
    ("rb", r"\bOpenSSL::PKey::EC\b", "EC"),
    ("rb", r"\bOpenSSL::PKey::DSA\b", "DSA"),
    ("rb", r"\bOpenSSL::PKey::DH\b", "DH"),
    (
        "rb",
        r#"\bOpenSSL::PKey\.generate_key\(\s*["']([\w-]+)["']"#,
        "",
    ),
    ("js", r"\bcrypto\.(sign|verify)\(\s*null\b", "ED"),
    ("go", r"\bssh\.KeyAlgo(RSA\w*|SigAlgoRSA\w*)\b", "RSA"),
    ("go", r"\bssh\.KeyAlgoDSA\b", "DSA"),
    ("go", r"\bssh\.KeyAlgo(ECDSA\d+|SKECDSA\d+)\b", "EC"),
    ("go", r"\bssh\.KeyAlgo(SK)?ED25519\b", "ED"),
    ("go", r"\bjwt\.SigningMethod(RSA|RSAPSS)\b", "RSA"),
    ("go", r"\bjwt\.SigningMethodECDSA\b", "EC"),
    ("go", r"\bjwt\.SigningMethodEd25519\b", "ED"),
    ("c", r"\bEVP_PKEY_CTX_set_rsa_\w+", "RSA"),
    ("c", r"\bEVP_PKEY_CTX_set_ec_\w+", "EC"),
    ("c", r"\bEVP_PKEY_CTX_set_dh_\w+", "DH"),
    ("rs", r"\brcgen::PKCS_ECDSA\w*", "EC"),
    ("rs", r"\brcgen::PKCS_RSA\w*", "RSA"),
    ("rs", r"\brcgen::PKCS_ED25519\b", "ED"),
    ("cs", r"\bnew\s+RsaSecurityKey\(", "RSA"),
    ("cs", r"\bnew\s+ECDsaSecurityKey\(", "EC"),
    // Java: auth0 java-jwt
    ("java", r"\bAlgorithm\.RSA(256|384|512)\(", "RSA"),
    ("java", r"\bAlgorithm\.ECDSA(256|384|512)\(", "EC"),
    // C: libsodium, mbed TLS
    (
        "c",
        r"\bcrypto_(sign|box|kx|scalarmult)(_ed25519|_curve25519(xsalsa20poly1305|xchacha20poly1305)?)?(_keypair|_seed_keypair|_detached|_verify_detached|_open|_open_easy|_open_detached|_easy|_seal|_seal_open|_base|_beforenm|_client_session_keys|_server_session_keys)?\s*\(",
        "ED",
    ),
    (
        "c",
        r"\bmbedtls_rsa_(gen_key|pkcs1_\w+|rsassa_\w+|rsaes_\w+|public|private)\s*\(|\bMBEDTLS_PK_RSA\b",
        "RSA",
    ),
    (
        "c",
        r"\bmbedtls_(ecp_gen_key(pair)?|ecdsa_(genkey|sign|verify|write_signature|read_signature)|ecdh_(gen_public|compute_shared|make_params|calc_secret))\w*\s*\(|\bMBEDTLS_ECP_DP_(SECP|BP)\w+",
        "EC",
    ),
    ("c", r"\bMBEDTLS_ECP_DP_CURVE(25519|448)\b", "ED"),
    (
        "c",
        r"\bmbedtls_dhm_(make_params|make_public|calc_secret)\s*\(",
        "DH",
    ),
    // Rust: jsonwebtoken, openssl, full paths of the RustCrypto and dalek crates
    ("rs", r"\bAlgorithm::(RS|PS)(256|384|512)\b", "RSA"),
    ("rs", r"\bAlgorithm::ES(256|384)\b", "EC"),
    ("rs", r"\bAlgorithm::EdDSA\b", "ED"),
    (
        "rs",
        r"\bRsa::(generate|private_key_from_\w+|public_key_from_\w+)\(",
        "RSA",
    ),
    (
        "rs",
        r"\bEcKey::(generate|private_key_from_\w+|public_key_from_\w+)\(",
        "EC",
    ),
    (
        "rs",
        r"\bPKey::generate_(ed25519|ed448|x25519|x448)\(",
        "ED",
    ),
    (
        "rs",
        r"\b(ed25519_dalek|x25519_dalek)::(SigningKey|VerifyingKey|Keypair|EphemeralSecret|ReusableSecret|StaticSecret|PublicKey)::",
        "ED",
    ),
    (
        "rs",
        r"\b(p256|p384|p521|k256)::(\w+::)*(SigningKey|VerifyingKey|SecretKey|PublicKey|EphemeralSecret)::",
        "EC",
    ),
    // PHP: phpseclib
    ("php", r"\bRSA::(createKey|load\w*)\(", "RSA"),
    ("php", r"\bDSA::(createKey|load\w*)\(", "DSA"),
    ("php", r#"\bEC::createKey\(\s*['"]([\w-]+)['"]"#, ""),
    // Ruby: rbnacl, ed25519, x25519
    (
        "rb",
        r"\bRbNaCl::(Signatures::Ed25519::)?(SigningKey|VerifyKey|PrivateKey|PublicKey|Box|SimpleBox)\b|\bEd25519::(SigningKey|VerifyKey)\b|\bX25519::Scalar\b",
        "ED",
    ),
    // Swift: CryptoKit / swift-crypto, Security framework
    ("swift", r"\bP(256|384|521)\.(Signing|KeyAgreement)\b", "EC"),
    ("swift", r"\bCurve25519\.(Signing|KeyAgreement)\b", "ED"),
    ("swift", r"\bkSecAttrKeyType(ECSECPrimeRandom|EC)\b", "EC"),
    (
        "swift",
        r"\bkSecAttrKeyTypeRSA\b|\b_RSA\.(Signing|Encryption)\b",
        "RSA",
    ),
    (
        "swift",
        r"\.rsa(Signature|Encryption)(Message|Digest|Raw|PKCS1|OAEP)\w*",
        "RSA",
    ),
    (
        "swift",
        r"\.(ecdsaSignature(Message|Digest|RFC4754)\w*|ecdhKeyExchange\w+|eciesEncryption\w+)",
        "EC",
    ),
    // generic operations: family inferred from the file / project
    ("py", r"\.(sign|verify|encrypt|decrypt|exchange)\(", "?"),
    (
        "js",
        r#"\b(crypto\.)?(sign|verify)\(|\.computeSecret\(|\b(jwt|jose)\.(sign|verify)\(|\.encrypt\([^)]*,\s*['"]RSA|\bsubtle\.(generateKey|importKey|unwrapKey|wrapKey|sign|verify|deriveKey|deriveBits|encrypt|decrypt)\("#,
        "?",
    ),
    (
        "go",
        r"\.(ECDH|Sign|SignASN1)\(|\.SignedString\(|\bssh\.(ParsePrivateKey|NewSignerFromKey|NewSignerFromSigner)\(|\bx509\.CreateCertificate(Request)?\(",
        "?",
    ),
    (
        "java",
        r"\.(signWith|verifyWith|initSign|initVerify|doPhase|generateSecret)\(",
        "?",
    ),
    (
        "c",
        r"\bEVP_(DigestSign|DigestVerify|PKEY_sign|PKEY_verify|PKEY_derive|PKEY_encrypt|PKEY_decrypt|PKEY_keygen|PKEY_Q_keygen|PKEY_CTX_new_from_name)(Init)?(_ex)?\(",
        "?",
    ),
    (
        "rs",
        r"\.(diffie_hellman|sign|verify|encrypt|decrypt|self_signed)\(|::random(_from_rng)?\(|\bagree_ephemeral\(|::generate(_pkcs8|_for)?\(",
        "?",
    ),
    (
        "cs",
        r"\.(SignData|VerifyData|SignHash|Encrypt|Decrypt|DeriveKeyMaterial|DeriveKeyFromHash|DeriveKeyFromHmac|DeriveRawSecretAgreement)\(",
        "?",
    ),
    ("php", r"\bopenssl_(sign|verify|pkey_new)\(", "?"),
    (
        "rb",
        r"\.(sign|verify|private_encrypt|public_encrypt|dh_compute_key|derive)\(|\bJWT\.(encode|decode)\(",
        "?",
    ),
];

pub struct LangRules {
    pub rules: Vec<&'static Rule>,
    pub any: Option<Regex>,
}

static ALL_RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    RULES
        .iter()
        .map(|(l, p, f)| Rule {
            langs: l,
            src: p,
            re: re(p),
            fam: f,
        })
        .collect()
});

/// buildLang: per-language rule lists and one combined regex used to skip lines that match no rule.
pub static LANG: LazyLock<HashMap<&'static str, LangRules>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    for lang in [
        "py", "js", "go", "java", "c", "rs", "cs", "php", "rb", "swift",
    ] {
        let mut rules = Vec::new();
        let mut parts = Vec::new();
        for r in ALL_RULES.iter() {
            if format!(",{},", r.langs).contains(&format!(",{lang},")) {
                rules.push(r);
                parts.push(format!("(?:{})", r.src));
            }
        }
        let any = if parts.is_empty() {
            None
        } else {
            Some(re(&parts.join("|")))
        };
        m.insert(lang, LangRules { rules, any });
    }
    m
});

fn lang_rules(lang: &str) -> Option<&'static LangRules> {
    LANG.get(lang)
}

// evidence of a QV family in a file (for inference): imports, key types
static FAM_EVIDENCE: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (r"(?i)\brsa\b|RSA|Rsa|RS256|PS256|SHA256withRSA", "RSA"),
        (r#"\bp(256|384|521)\b|\bk256\b|\becdsa\b|\bECDSA\b|\bEcdsa|\bECDH\b|\becdh::P|ES256|ES384|\bec\.|EVP_PKEY_EC\b|"EC"|'ec'|prime256v1|secp\d+r1|ECC\.|elliptic\."#, "EC"),
        (r"(?i)ed25519|ed448|x25519|x448|eddsa|curve25519|nacl", "ED"),
        (r"\bdsa\b|\bDSA\b", "DSA"),
        (r"\bdh\.|\bDH\b|DiffieHellman", "DH"),
    ]
    .iter()
    .map(|(p, f)| (re(p), *f))
    .collect()
});

static MLKEM_LINE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)aead|gcm|chacha|fernet|secretbox|mlkem|ml-kem|ml_kem|kyber|ml-dsa|mldsa|aesgcm|aes|hmac|chacha|createCipheriv|createHmac|Cipher\.getInstance\("AES"#,
    )
});

// ---------- config / script rules ----------

static CFG_KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?i)^\s*-?\s*"?([A-Za-z_][\w.\-]*)"?\s*[:=]?\s*(.*)$"#));
static CFG_KEY_ALGO: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(curve|group|kex|sigalg|signature|algorithm|alg$|_alg|keytype|key_type|key-type|keyalg|hostkey|host_key|pubkey|cipher|ecdh|key_spec|keyspec|master_key_spec|privatekey|private_key|key_algorithm|jwt|kx)",
    )
});
static NGINX_LIKE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^\s*(ssl_ecdh_curve|ssl_conf_command\s+(groups|curves|signaturealgorithms)|ssl-default-(bind|server)-(curves|sigalgs|ciphersuites|ciphers)|ssl_ciphers|ssl-ciphers|SSLCipherSuite|SSLProxyCipherSuite|cipher_suites|cipher-suites|ciphers|curves|sigalgs|SSLOpenSSLConfCmd\s+(Curves|Groups|SignatureAlgorithms)|KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms|HostbasedAcceptedAlgorithms|Groups|Curves|SignatureAlgorithms|ecdh_curves|ecdh-curves|ecdhCurve|kx_groups)\b\s*[:=]?\s*(.+)$",
    )
});
/// strongSwan / Libreswan proposals: ipsec.conf (ike, esp, ah) and swanctl.conf (proposals, esp_proposals)
static IPSEC: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)^\s*(ike|esp|ah|proposals|esp_proposals|ah_proposals|phase2alg)\s*=\s*(\S.*)$")
});
static IPSEC_GROUP: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(?:^|[-+;\s])(modp\d+(?:s\d+)?|ecp\d+(?:bp)?|x25519|x448|curve25519|curve448)(?:$|[-+;!\s])",
    )
});
static WG_KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)^(PrivateKey|PublicKey)\s*=\s*[A-Za-z0-9+/]{43}=$"));
static DEFAULT_BITS: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)^\s*default_bits\s*=\s*\d+"));
static HOST_KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)^\s*HostKey\s+\S*?(rsa|ecdsa|ed25519|dsa)\w*"));
static SSH_KEYGEN: LazyLock<Regex> = LazyLock::new(|| re(r"\bssh-keygen\b.*?\s-t\s+([\w-]+)"));
static OPENSSL_CMD: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\bopenssl\s+(genrsa|gendsa|dsaparam|dhparam|ecparam|genpkey|req|x509)\b(.*)")
});
static OPENSSL_ALGO: LazyLock<Regex> = LazyLock::new(|| {
    re(r"-(algorithm|newkey)\s+([\w:-]+)|-name\s+([\w-]+)|-pkeyopt\s+ec_paramgen_curve:([\w-]+)")
});
static DENY_LIST: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)(block|deny|denied|forbid|disallow|reject|banned|deprecated|legacy_names|blocked)")
});
static LOG_LINE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b(raise|throw)\b|\b(log|logger|console|print|println|printf|fmt\.(Print|Errorf|Sprintf)|panic|warn|error|debug|info)\b\s*[.(]|\w*(Error|Exception)\(",
    )
});

// ---------- scanner ----------

pub struct FileData {
    pub rel: Vec<u8>,
    pub path: PathBuf,
    pub lang: &'static str,
    pub lines: Option<Vec<Vec<u8>>>,
    pub code: Vec<Vec<u8>>,
    pub is_test: bool,
    pub project: Vec<u8>,
    pub ff: OnceLock<Vec<&'static str>>,
}

impl FileData {
    pub fn new(rel: Vec<u8>, path: PathBuf) -> FileData {
        FileData {
            rel,
            path,
            lang: "",
            lines: None,
            code: Vec::new(),
            is_test: false,
            project: Vec::new(),
            ff: OnceLock::new(),
        }
    }
}

/// load: classify a file and split it into lines (text = file bytes, already read safely).
pub fn load(f: &mut FileData, text: &[u8]) {
    let base = base(&f.rel).to_vec();
    let ext = lower(ext(&base));
    f.lang = if MAKEFILE.is_match(&base) {
        "sh" // recipes run openssl and ssh-keygen; still a manifest for project roots
    } else if MANIFEST.is_match(&base) {
        "manifest"
    } else if key_ext(&ext) || (contains(text, b"-----BEGIN ") && code_ext(&ext).is_empty()) {
        "key"
    } else if !code_ext(&ext).is_empty() {
        code_ext(&ext)
    } else if script_ext(&ext) || text.starts_with(b"#!") {
        "sh"
    } else if cfg_ext(&ext)
        || NO_CFG_NAME.is_match(&base)
        || base.ends_with(b"_config")
        || base.starts_with(b".env")
        || base.ends_with(b".env")
    {
        "cfg"
    } else {
        return;
    };
    let lines: Vec<Vec<u8>> = text
        .split(|&c| c == b'\n')
        .map(|l| {
            if l.len() > 8192 {
                l[..8192].to_vec()
            } else {
                l.to_vec()
            }
        }) // minified / generated lines: match only the start
        .collect();
    f.is_test = TEST_PATH.is_match(&f.rel);
    f.code = match f.lang {
        "key" | "manifest" => lines.clone(),
        "cfg" => {
            if ext == b".json" {
                lines.clone()
            } else {
                strip_comments(&lines, "cfg")
            }
        }
        l => strip_comments(&lines, l),
    };
    if ext == b".tf" {
        blank_tf_prose(&mut f.code);
    }
    f.lines = Some(lines);
}

static TF_PROSE: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"^\s*(description|error_message|condition)\s*=\s*(<<-?\s*([A-Za-z_][A-Za-z0-9_]*))?"#)
});

/// Terraform: blanks variable/output descriptions, validation conditions and error messages
/// (prose that names algorithms without setting them), including heredoc descriptions.
fn blank_tf_prose(code: &mut [Vec<u8>]) {
    let mut end: Option<Vec<u8>> = None;
    for l in code.iter_mut() {
        if let Some(t) = &end {
            let done = trim_space(l) == t.as_slice();
            l.clear();
            if done {
                end = None;
            }
            continue;
        }
        if let Some(m) = submatch(&TF_PROSE, l) {
            if !m[3].is_empty() {
                end = Some(m[3].to_vec());
            }
            l.clear();
        }
    }
}

/// projects: project root of each file (top-most ancestor directory holding a manifest).
pub fn projects(files: &[FileData]) -> impl Fn(&[u8]) -> Vec<u8> {
    let mut roots: HashSet<Vec<u8>> = HashSet::new();
    for f in files {
        if MANIFEST.is_match(base(&f.rel)) {
            roots.insert(dir(&f.rel));
        }
    }
    move |rel: &[u8]| {
        let mut d = dir(rel);
        let mut best: Option<Vec<u8>> = None;
        loop {
            if roots.contains(&d) {
                best = Some(d.clone());
            }
            if d == b"." || d == b"/" || d.is_empty() {
                break;
            }
            d = dir(&d);
        }
        match best {
            Some(b) if !b.is_empty() => b,
            _ => match rel.iter().position(|&c| c == b'/') {
                Some(i) => rel[..i].to_vec(),
                None => b".".to_vec(),
            },
        }
    }
}

/// Word -> occurrence count for one project's source text.
pub type WordCounts = HashMap<Vec<u8>, u32>;

pub struct Ctx<'a> {
    pub files: &'a [FileData],
    pub consts: HashMap<Vec<u8>, HashMap<Vec<u8>, Vec<u8>>>,
    pub proj_text: HashMap<Vec<u8>, Vec<u8>>,
    pub proj_files: HashMap<Vec<u8>, Vec<usize>>,
    pub pf_cache: Mutex<HashMap<Vec<u8>, Vec<&'static str>>>,
    pub wc_cache: Mutex<HashMap<Vec<u8>, std::sync::Arc<WordCounts>>>,
    pub omit_evidence: bool,
}

static CONST_DEF: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"\b(?:static\s+final\s+String|const|final\s+String|static\s+readonly\s+string|const\s+string)\s+([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?=\s*"([^"]*)"|^\s*([A-Z][A-Z0-9_]{2,})\s*=\s*['"]([^'"]*)['"]"#,
    )
});
static TF_VAR: LazyLock<Regex> = LazyLock::new(|| re(r#"^\s*variable\s+"(\w+)""#));
static TF_DEFAULT: LazyLock<Regex> = LazyLock::new(|| re(r#"^\s*default\s*=\s*"([^"]*)""#));
static PROP_LINE: LazyLock<Regex> =
    LazyLock::new(|| re(r#"^\s*"?([\w.\-]+)"?\s*[=:]\s*(.+?),?\s*$"#));

impl<'a> Ctx<'a> {
    /// project-level indexes: constants, family evidence, function references
    pub fn new(files: &'a [FileData], omit_evidence: bool) -> Ctx<'a> {
        let mut consts: HashMap<Vec<u8>, HashMap<Vec<u8>, Vec<u8>>> = HashMap::new();
        let mut proj_text: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        let mut proj_files: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        for (idx, f) in files.iter().enumerate() {
            if f.lines.is_none() || f.lang.is_empty() || f.lang == "key" || f.lang == "manifest" {
                continue;
            }
            let c = consts.entry(f.project.clone()).or_default();
            proj_text.entry(f.project.clone()).or_default();
            for l in &f.code {
                for m in submatch_all(&CONST_DEF, l) {
                    let mut k = m[1].to_vec();
                    k.extend_from_slice(m[3]);
                    let mut v = m[2].to_vec();
                    v.extend_from_slice(m[4]);
                    c.insert(k, v);
                }
                if f.lang == "cfg" {
                    if let Some(m) = submatch(&PROP_LINE, l) {
                        c.insert(m[1].to_vec(), trim_space(m[2]).to_vec());
                    }
                }
            }
            if f.rel.ends_with(b".tf") {
                let mut cur: Vec<u8> = Vec::new();
                for l in &f.code {
                    if let Some(m) = submatch(&TF_VAR, l) {
                        cur = m[1].to_vec();
                    } else if let Some(m) = submatch(&TF_DEFAULT, l) {
                        if !cur.is_empty() {
                            c.insert(cur.clone(), m[1].to_vec());
                            cur.clear();
                        }
                    }
                }
            }
            if !f.is_test {
                let t = proj_text.get_mut(&f.project).unwrap();
                for l in &f.code {
                    t.extend_from_slice(l);
                    t.push(b'\n');
                }
            }
            if !f.is_test && f.lang != "cfg" {
                proj_files.entry(f.project.clone()).or_default().push(idx);
            }
        }
        Ctx {
            files,
            consts,
            proj_text,
            proj_files,
            pf_cache: Mutex::new(HashMap::new()),
            wc_cache: Mutex::new(HashMap::new()),
            omit_evidence,
        }
    }

    fn fams_of(&self, f: &FileData) -> Vec<&'static str> {
        f.ff.get_or_init(|| {
            let ff = api_fams(f);
            if ff.is_empty() {
                file_fams(f)
            } else {
                ff
            }
        })
        .clone()
    }

    /// projectFams: families evidenced anywhere in the project's non-test code (computed once per project, on demand).
    fn project_fams(&self, p: &[u8]) -> Vec<&'static str> {
        let mut cache = self.pf_cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(v) = cache.get(p) {
            return v.clone();
        }
        let mut out: Vec<&'static str> = Vec::new();
        if let Some(idxs) = self.proj_files.get(p) {
            for &i in idxs {
                for fam in file_fams(&self.files[i]) {
                    if !out.contains(&fam) {
                        out.push(fam);
                    }
                }
                if out.len() == 5 {
                    break; // every family present: nothing more to learn
                }
            }
        }
        cache.insert(p.to_vec(), out.clone());
        out
    }

    /// wordCounts: identifier frequencies over a project's non-test code, computed once per project.
    fn word_counts(&self, p: &[u8]) -> std::sync::Arc<HashMap<Vec<u8>, u32>> {
        let mut cache = self.wc_cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(m) = cache.get(p) {
            return m.clone();
        }
        let mut m: HashMap<Vec<u8>, u32> = HashMap::new();
        if let Some(t) = self.proj_text.get(p) {
            for w in WORD_RE.find_iter(t) {
                *m.entry(w.as_bytes().to_vec()).or_insert(0) += 1;
            }
        }
        let m = std::sync::Arc::new(m);
        cache.insert(p.to_vec(), m.clone());
        m
    }

    /// deadRanges marks lines inside functions that are defined but never referenced anywhere else in the project.
    fn dead_ranges(&self, f: &FileData) -> HashSet<usize> {
        let mut dead = HashSet::new();
        let re = match fn_def(f.lang) {
            Some(r) => r,
            None => return dead,
        };
        if !self.proj_text.contains_key(&f.project) {
            return dead;
        }
        let counts = self.word_counts(&f.project);
        for (i, l) in f.code.iter().enumerate() {
            let m = match submatch(re, l) {
                Some(m) => m,
                None => continue,
            };
            let name = m[m.len() - 1];
            if name == b"main"
                || name == b"init"
                || name.starts_with(b"__")
                || name == b"if"
                || name == b"while"
                || name == b"for"
                || name == b"switch"
                || name == b"return"
            {
                continue;
            }
            if f.lang == "go" && name[0].is_ascii_uppercase() {
                continue; // exported: may be used by other packages
            }
            if f.lang == "rs" && contains(l, b"pub ") {
                continue;
            }
            if f.lang == "c" && !trim_space(l).starts_with(b"static") {
                continue; // external linkage: may be called from another library
            }
            if f.lang == "js" && contains(l, b"export") {
                continue;
            }
            if f.lang == "py" && (!name.starts_with(b"_") || !m[1].is_empty()) {
                continue; // public or method: may be called from outside the project
            }
            if counts.get(name).copied().unwrap_or(0) > 1 {
                continue;
            }
            // mark the body
            let end = body_end(f, i);
            for k in i + 1..=end + 1 {
                dead.insert(k);
            }
        }
        dead
    }

    pub fn scan_file(&self, f: &FileData) -> Vec<Finding> {
        let mut out = Vec::new();
        let empty = HashMap::new();
        let consts = self.consts.get(&f.project).unwrap_or(&empty);
        let lines = match &f.lines {
            Some(l) if !f.is_test && f.lang != "manifest" => l,
            _ => return out,
        };
        let _ = lines;
        let mut seen = HashSet::new();
        if f.lang == "key" {
            scan_keys(f, &mut out, &mut seen, self.omit_evidence);
            return out;
        }
        if f.lang == "cfg" || f.lang == "sh" {
            scan_config(f, &mut out, &mut seen, consts, self.omit_evidence);
            return out;
        }
        let dead = self.dead_ranges(f);
        let mut inferred: &'static str = "";
        let mut infer_done = false;
        let mut has_cipheriv: Option<bool> = None;
        let omit = self.omit_evidence;
        let lr = lang_rules(f.lang);
        let imported = import_rules(f);
        for (i, l) in f.code.iter().enumerate() {
            let ln = i + 1;
            if trim_space(l).is_empty() || dead.contains(&ln) {
                continue;
            }
            if is_import(l, f.lang) {
                continue;
            }
            let mut by_import = false;
            for (r, fam) in &imported {
                if r.is_match(l) {
                    by_import = true;
                    add(&mut out, &mut seen, f, ln, fam, "api", l, omit);
                }
            }
            let rules: &[&Rule] = match lr {
                _ if by_import => &[], // the import says which algorithm it is

                Some(LangRules {
                    rules,
                    any: Some(a),
                }) if a.is_match(l) => rules,
                _ => &[],
            };
            for r in rules {
                let m = match submatch(&r.re, l) {
                    Some(m) => m,
                    None => continue,
                };
                match r.fam {
                    "" => {
                        for g in &m[1..] {
                            let fam = classify_api_arg(g);
                            if !fam.is_empty() {
                                add(&mut out, &mut seen, f, ln, fam, "api", l, omit);
                            }
                        }
                    }
                    "@list" => {
                        for fam in classify_list(m[m.len() - 1], false) {
                            add(&mut out, &mut seen, f, ln, fam, "api", l, omit);
                        }
                    }
                    "@const" => {
                        let name = m[2];
                        if name.starts_with(b"\"") {
                            continue;
                        }
                        let key = match name.iter().rposition(|&c| c == b'.') {
                            Some(p) => &name[p + 1..],
                            None => name,
                        };
                        if let Some(v) = consts.get(key) {
                            let fam = classify_api_arg(v);
                            if !fam.is_empty() {
                                add(&mut out, &mut seen, f, ln, fam, "constant", l, omit);
                            }
                        }
                    }
                    "?" => {
                        if MLKEM_LINE.is_match(l) && !contains(l, b"RSA") {
                            continue;
                        }
                        if !infer_done {
                            infer_done = true;
                            let ff = self.fams_of(f);
                            if ff.len() == 1 {
                                inferred = ff[0];
                            } else if ff.is_empty() {
                                let pf = self.project_fams(&f.project);
                                if pf.len() == 1 {
                                    inferred = pf[0];
                                }
                            }
                        }
                        if !inferred.is_empty() {
                            let skip = f.lang == "js"
                                && {
                                    *has_cipheriv.get_or_insert_with(|| {
                                        contains(&join(&f.code, b"\n"), b"createCipheriv")
                                    })
                                }
                                && !contains(l, b"sign")
                                && !contains(l, b"Secret");
                            if !skip {
                                add(&mut out, &mut seen, f, ln, inferred, "inferred", l, omit);
                            }
                        }
                    }
                    fam => add(&mut out, &mut seen, f, ln, fam, "api", l, omit),
                }
            }
            // algorithm names in string literals of code (JWT algs, curve lists, JCA strings, config keys in code)
            if contains_any(l, b"\"'`") && !LOG_LINE.is_match(l) && !DENY_LIST.is_match(l) {
                let mut cmp_lits: HashSet<Vec<u8>> = HashSet::new();
                for m in submatch_all(&CMP_LIT, l) {
                    let mut k = m[1].to_vec();
                    k.extend_from_slice(m[2]);
                    cmp_lits.insert(k);
                }
                let lits = literals(l);
                for s in &lits {
                    if cmp_lits.contains(s) {
                        continue;
                    }
                    let mut weak = false;
                    let ts = trim_space(s);
                    if weak_tok(&lower(ts)).is_some() && ts == &s[..] && lits.len() <= 2 {
                        weak = true; // exact quoted "RSA" / 'ec' as a value
                    }
                    if contains(s, b" ") && !contains_any(s, b":,") {
                        continue; // prose
                    }
                    for fam in classify_list(s, weak) {
                        add(&mut out, &mut seen, f, ln, fam, "constant", l, omit);
                    }
                }
            }
            // runtime:
            for fam in const_uses(l, consts) {
                add(&mut out, &mut seen, f, ln, fam, "runtime", l, omit);
            }
            // runtime selection: a value read from config/env feeding a crypto setting
            if RUNTIME_SEL.is_match(l) {
                for fam in proj_fam_from_config(consts, l) {
                    add(&mut out, &mut seen, f, ln, fam, "runtime", l, omit);
                }
            }
        }
        out
    }
}

// ---------- names whose family depends on the import ----------

static RS_USE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?m)^\s*(?:pub\s+)?use\s+(?:::)?(ed25519_dalek|x25519_dalek|p256|p384|p521|k256)::([^;]+);",
    )
});
static PY_FROM: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?m)^\s*from\s+(ecdsa(?:\.keys)?|nacl\.signing|nacl\.public)\s+import\s+(\([^)]*\)|[^\n]+)",
    )
});
static JS_NOBLE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"\b(?:import|const|let|var)\s+(\{[^}]*\}|\*\s*as\s+[\w$]+|[\w$]+)\s*(?:from\s*|=\s*require\(\s*)['"]@noble/(curves/[\w.-]+|ed25519|secp256k1)['"]"#,
    )
});
/// `name`, `name as alias` (Python, Rust, ES modules) or `name: alias` (CommonJS destructuring)
static IMPORT_NAME: LazyLock<Regex> = LazyLock::new(|| {
    re(r"([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*)|\s*:\s*([A-Za-z_$][\w$]*))?")
});

/// Uses of names such as `SigningKey` that mean Ed25519 in one package and ECDSA in another.
/// Returns one regex per family, built from what this file imports.
fn import_rules(f: &FileData) -> Vec<(Regex, &'static str)> {
    let mut names: Vec<(Vec<u8>, &'static str)> = Vec::new();
    let mut put = |list: &[u8], fam_of: &dyn Fn(&[u8]) -> &'static str| {
        for m in submatch_all(&IMPORT_NAME, list) {
            let fam = fam_of(m[1]);
            let local = [m[2], m[3]].concat();
            let local = if local.is_empty() {
                m[1].to_vec()
            } else {
                local
            };
            if !fam.is_empty() && local != b"_" {
                names.push((local, fam));
            }
        }
    };
    let call = match f.lang {
        "rs" => {
            let text = join(&f.code, b"\n");
            for m in submatch_all(&RS_USE, &text) {
                let fam = if m[1].ends_with(b"_dalek") {
                    "ED"
                } else {
                    "EC"
                };
                put(m[2], &|n| match n {
                    b"SigningKey" | b"VerifyingKey" | b"Keypair" | b"SecretKey" | b"PublicKey"
                    | b"EphemeralSecret" | b"ReusableSecret" | b"StaticSecret" => fam,
                    _ => "",
                });
            }
            r"::(?:generate|random|new|from|try_from)\w*\("
        }
        "py" => {
            let text = join(&f.code, b"\n");
            for m in submatch_all(&PY_FROM, &text) {
                let fam = if m[1].starts_with(b"ecdsa") {
                    "EC"
                } else {
                    "ED"
                };
                put(m[2], &|n| match n {
                    b"SigningKey" | b"VerifyingKey" | b"VerifyKey" | b"PrivateKey"
                    | b"PublicKey" | b"Box" | b"SealedBox" => fam,
                    _ => "",
                });
            }
            r"(?:\.(?:generate|from_\w+))?\("
        }
        "js" => {
            let text = join(&f.code, b"\n");
            for m in submatch_all(&JS_NOBLE, &text) {
                let whole = if contains(m[2], b"25519") || contains(m[2], b"448") {
                    "ED"
                } else {
                    "EC"
                };
                if m[1].starts_with(b"{") {
                    put(m[1], &|n| match n {
                        b"ed25519" | b"x25519" | b"ed448" | b"x448" | b"ed25519ph"
                        | b"ed25519ctx" => "ED",
                        b"p256" | b"p384" | b"p521" | b"secp256r1" | b"secp384r1"
                        | b"secp521r1" | b"secp256k1" | b"schnorr" => "EC",
                        _ => "",
                    });
                } else if let Some(n) = WORD_RE.find_iter(m[1]).last() {
                    put(n.as_bytes(), &|_| whole);
                }
            }
            r"\.(?:sign|signAsync|verify|verifyAsync|getPublicKey|getPublicKeyAsync|getSharedSecret|keygen|keygenAsync)\("
        }
        "go" => {
            if f.code
                .iter()
                .any(|l| contains(l, b"\"golang.org/x/crypto/nacl/box\""))
            {
                names.push((b"box".to_vec(), "ED"));
            }
            r"\.(?:GenerateKey|Seal|SealAnonymous|SealAfterPrecomputation|Open|OpenAnonymous|OpenAfterPrecomputation|Precompute)\("
        }
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for fam in ["EC", "ED"] {
        let mut ns: Vec<String> = names
            .iter()
            .filter(|(_, x)| *x == fam)
            .map(|(n, _)| quote_meta(n))
            .collect();
        ns.sort();
        ns.dedup();
        if !ns.is_empty() {
            out.push((
                re(&format!(r"(?:^|[^\w.$])(?:{}){}", ns.join("|"), call)),
                fam,
            ));
        }
    }
    out
}

/// apiFams: families of the fixed-family API rules that hit this file (strongest evidence for inference)
fn api_fams(f: &FileData) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    let lr = match lang_rules(f.lang) {
        Some(lr) => lr,
        None => return out,
    };
    let a = match &lr.any {
        Some(a) => a,
        None => return out,
    };
    for l in &f.code {
        if !a.is_match(l) {
            continue;
        }
        for r in &lr.rules {
            if r.fam.is_empty() || r.fam == "?" || r.fam.starts_with('@') {
                continue;
            }
            if r.re.is_match(l) && !out.contains(&r.fam) {
                out.push(r.fam);
            }
        }
    }
    out
}

fn file_fams(f: &FileData) -> Vec<&'static str> {
    let txt = join(&f.code, b"\n");
    FAM_EVIDENCE
        .iter()
        .filter(|(r, _)| r.is_match(&txt))
        .map(|(_, fam)| *fam)
        .collect()
}

static SECRET_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)((?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth)[\w.\-]*["']?\s*[:=]\s*)("[^"]*"|'[^']*'|\S+)"#,
    )
});
static LONG_BLOB: LazyLock<Regex> = LazyLock::new(|| re(r"[A-Za-z0-9+/=_\-]{32,}"));

/// redact removes likely secrets from evidence: values assigned to secret-like names and long base64/hex blobs.
pub fn redact(s: &[u8]) -> Vec<u8> {
    let s = SECRET_ASSIGN.replace_all(s, &b"${1}<redacted>"[..]);
    let s = LONG_BLOB.replace_all(&s, &b"<redacted>"[..]);
    clean(&s)
}

#[allow(clippy::too_many_arguments)]
fn add(
    out: &mut Vec<Finding>,
    seen: &mut HashSet<(usize, &'static str)>,
    f: &FileData,
    line: usize,
    fam: &'static str,
    kind: &'static str,
    ev: &[u8],
    omit: bool,
) {
    if fam.is_empty() {
        return;
    }
    if !seen.insert((line, fam)) {
        return;
    }
    let mut ev = redact(trim_space(ev));
    if ev.len() > 120 {
        ev.truncate(120);
    }
    if omit {
        ev.clear();
    }
    out.push(Finding {
        file: clean(&f.rel),
        line,
        algorithm: fam,
        kind,
        evidence: ev,
        fingerprint: String::new(),
    });
}

static CMP_LIT: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?:==|!=)=?\s*["']([^"']*)["']|["']([^"']*)["']\s*(?:==|!=)"#));
static CRYPTO_CUE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)jwt|sign|verify|encode|decode|algorithm|getinstance|curve|keygen|generate|ecdh|kex|cipher|signingmethod|key|token|tls|ssl|cert",
    )
});
static WORD_RE: LazyLock<Regex> = LazyLock::new(|| re(r"[A-Za-z_$][\w$]*"));

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `\b` + QuoteMeta(w) + `\s*[:=]\s*["'\[]` matches somewhere in l
fn is_definition(l: &[u8], w: &[u8]) -> bool {
    let sp = |c: u8| matches!(c, b'\t' | b'\n' | 0x0c | b'\r' | b' ');
    let mut start = 0;
    while let Some(p) = find(&l[start..], w) {
        let i = start + p;
        start = i + 1;
        let before = i > 0 && is_word(l[i - 1]);
        let after = is_word(w[0]);
        if before == after {
            continue;
        }
        let mut j = i + w.len();
        while j < l.len() && sp(l[j]) {
            j += 1;
        }
        if j >= l.len() || (l[j] != b':' && l[j] != b'=') {
            continue;
        }
        j += 1;
        while j < l.len() && sp(l[j]) {
            j += 1;
        }
        if j < l.len() && matches!(l[j], b'"' | b'\'' | b'[') {
            return true;
        }
    }
    false
}

/// constUses: identifiers on this line that are constants / config keys whose value names QV crypto.
fn const_uses(l: &[u8], consts: &HashMap<Vec<u8>, Vec<u8>>) -> Vec<&'static str> {
    let mut out = Vec::new();
    if !CRYPTO_CUE.is_match(l) {
        return out;
    }
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut words: Vec<Vec<u8>> = WORD_RE
        .find_iter(l)
        .map(|m| m.as_bytes().to_vec())
        .collect();
    words.extend(literals(l));
    for w in words {
        let v = match consts.get(&w) {
            Some(v) => v,
            None => continue,
        };
        if w.len() < 3 || seen.contains(&w) {
            continue;
        }
        seen.insert(w.clone());
        if is_definition(l, &w) {
            continue; // the definition itself
        }
        out.extend(classify_list(v, true));
    }
    out
}

static RUNTIME_SEL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)(ecdhCurve|curves|groups|kx_groups|algorithm|alg|sigalgs)\s*[:=]\s*[^,;]*(process\.env|os\.environ|getenv|getProperty|config|cfg|settings|AUTH\[|\[["'])"#,
    )
});

fn proj_fam_from_config(consts: &HashMap<Vec<u8>, Vec<u8>>, line: &[u8]) -> Vec<&'static str> {
    // find config values whose key name appears in the line
    let mut out: Vec<&'static str> = Vec::new();
    for (k, v) in consts {
        let kk = match k.iter().rposition(|&c| c == b'.') {
            Some(p) => &k[p + 1..],
            None => &k[..],
        };
        if kk.len() < 3 || !contains(line, kk) {
            continue;
        }
        for fam in classify_list(v, true) {
            if !out.contains(&fam) {
                out.push(fam);
            }
        }
    }
    out
}

pub fn classify_api_arg(s: &[u8]) -> &'static str {
    let s = trim_set(s, b"\"' ");
    if s.is_empty() {
        return "";
    }
    let f = classify(s, true);
    if !f.is_empty() {
        return f;
    }
    let u = upper(s);
    let u = &u[..];
    if PQ_TOK.is_match(s) {
        ""
    } else if u.starts_with(b"RSA") || contains(u, b"WITHRSA") || u == b"RSA_PSS" {
        "RSA"
    } else if contains(u, b"ECDSA")
        || u.starts_with(b"EC")
        || u.starts_with(b"SECP")
        || u.starts_with(b"PRIME")
        || u == b"SM2"
        || u.starts_with(b"P-")
    {
        "EC"
    } else if contains(u, b"ED25519")
        || contains(u, b"ED448")
        || contains(u, b"X25519")
        || contains(u, b"X448")
        || u == b"XDH"
        || u == b"EDDSA"
    {
        "ED"
    } else if contains(u, b"WITHDSA") || u == b"DSA" {
        "DSA"
    } else if u == b"DH" || u == b"DHX" || u == b"DIFFIEHELLMAN" {
        "DH"
    } else {
        ""
    }
}

static CS_USING: LazyLock<Regex> =
    LazyLock::new(|| re(r"^using\s+(static\s+)?[\w.]+\s*(=\s*[\w.]+\s*)?;"));

pub fn is_import(l: &[u8], lang: &str) -> bool {
    let t = trim_space(l);
    match lang {
        "py" => t.starts_with(b"import ") || t.starts_with(b"from "),
        "js" => t.starts_with(b"import ") || (contains(t, b"require(") && !contains(t, b"('")),
        "go" => t.starts_with(b"import ") || (t.starts_with(b"\"") && t.ends_with(b"\"")),
        "java" => t.starts_with(b"import ") || t.starts_with(b"package "),
        "c" => t.starts_with(b"#include"),
        "rs" => t.starts_with(b"use ") || t.starts_with(b"extern crate"),
        "cs" => CS_USING.is_match(t),
        "rb" | "php" => t.starts_with(b"require") || t.starts_with(b"use "),
        _ => false,
    }
}

static FN_DEF: LazyLock<HashMap<&'static str, Regex>> = LazyLock::new(|| {
    HashMap::from([
        ("py", re(r"^(\s*)def\s+([A-Za-z_]\w*)\s*\(")),
        (
            "js",
            re(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\("),
        ),
        ("go", re(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(")),
        (
            "rs",
            re(r"^\s*(?:pub(?:\([^)]*\))?\s+)?fn\s+([A-Za-z_]\w*)"),
        ),
        (
            "c",
            re(r"^(?:static\s+)?[\w\s\*]+?\b([A-Za-z_]\w*)\s*\([^;]*$"),
        ),
    ])
});

fn fn_def(lang: &str) -> Option<&'static Regex> {
    FN_DEF.get(lang)
}

fn indent_len(t: &[u8]) -> usize {
    t.len() - trim_left_set(t, b" \t").len()
}

fn body_end(f: &FileData, start: usize) -> usize {
    if f.lang == "py" {
        let ind = indent_len(&f.code[start]);
        let mut end = start;
        for k in start + 1..f.code.len() {
            let t = &f.code[k];
            if trim_space(t).is_empty() {
                continue;
            }
            if indent_len(t) <= ind {
                break;
            }
            end = k;
        }
        return end;
    }
    let mut depth: i64 = 0;
    let mut opened = false;
    for k in start..f.code.len() {
        for &c in &f.code[k] {
            if c == b'{' {
                depth += 1;
                opened = true;
            } else if c == b'}' {
                depth -= 1;
            }
        }
        if opened && depth <= 0 {
            return k;
        }
    }
    start
}

static YAML_KEY: LazyLock<Regex> = LazyLock::new(|| re(r#"^(\s*)-?\s*"?([\w.\-]+)"?\s*:\s*$"#));
static YAML_ITEM: LazyLock<Regex> = LazyLock::new(|| re(r"^(\s*)-\s+(.+)$"));
static TYPE_KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)^(type|key_type|keytype|kty|key_algorithm|keyalgorithm|algo)$"));
static VAR_REF: LazyLock<Regex> =
    LazyLock::new(|| re(r"\bvar\.(\w+)|\$\{\s*([A-Za-z_]\w*)\s*\}|\$([A-Z_][A-Z0-9_]+)"));

pub fn scan_config(
    f: &FileData,
    out: &mut Vec<Finding>,
    seen: &mut HashSet<(usize, &'static str)>,
    consts: &HashMap<Vec<u8>, Vec<u8>>,
    omit: bool,
) {
    let has = |s: &[u8]| f.code.iter().any(|l| trim_space(l) == s);
    let wireguard = f.rel.ends_with(b".conf") && (has(b"[Interface]") || has(b"[Peer]"));
    let mut list_key: Vec<u8> = Vec::new();
    let mut list_indent: isize = -1;
    for (i, l) in f.code.iter().enumerate() {
        let ln = i + 1;
        let t = trim_space(l);
        if t.is_empty() || (DENY_LIST.is_match(t) && !NGINX_LIKE.is_match(t)) {
            continue;
        }
        if let Some(m) = submatch(&YAML_KEY, l) {
            list_key = m[2].to_vec();
            list_indent = m[1].len() as isize;
            continue;
        }
        let ym = submatch(&YAML_ITEM, l);
        if let Some(m) = &ym {
            if !list_key.is_empty()
                && m[1].len() as isize >= list_indent
                && (CFG_KEY_ALGO.is_match(&list_key)
                    || NGINX_LIKE.is_match(&[&list_key[..], b" x"].concat()))
            {
                for fam in classify_list(m[2], true) {
                    add(out, seen, f, ln, fam, "config", l, omit);
                }
                continue;
            }
        } else if !t.starts_with(b"-") && indent_len(l) as isize <= list_indent {
            list_key.clear();
            list_indent = -1;
        }
        if DH_PARAM.is_match(t) {
            add(out, seen, f, ln, "DH", "config", l, omit);
            continue;
        }
        if let Some(m) = submatch(&NGINX_LIKE, t) {
            for fam in classify_list(m[m.len() - 1], true) {
                add(out, seen, f, ln, fam, "config", l, omit);
            }
            continue;
        }
        if let Some(m) = submatch(&IPSEC, t) {
            // one proposal per comma; a proposal with an ML-KEM exchange is hybrid
            for p in m[2].split(|&c| c == b',').filter(|p| !PQ_TOK.is_match(p)) {
                for x in submatch_all(&IPSEC_GROUP, p) {
                    let fam = match lower(x[1]) {
                        g if g.starts_with(b"modp") => "DH",
                        g if g.starts_with(b"ecp") => "EC",
                        _ => "ED",
                    };
                    add(out, seen, f, ln, fam, "config", l, omit);
                }
            }
            continue;
        }
        if wireguard && WG_KEY.is_match(t) {
            add(out, seen, f, ln, "ED", "config", l, omit);
            continue;
        }
        if DEFAULT_BITS.is_match(t) {
            add(out, seen, f, ln, "RSA", "config", l, omit);
            continue;
        }
        if let Some(m) = submatch(&HOST_KEY, t) {
            add(out, seen, f, ln, classify_api_arg(m[1]), "config", l, omit);
            continue;
        }
        if let Some(m) = submatch(&SSH_KEYGEN, t) {
            add(out, seen, f, ln, classify_api_arg(m[1]), "script", l, omit);
            continue;
        }
        if let Some(m) = submatch(&OPENSSL_CMD, t) {
            match m[1] {
                b"genrsa" => add(out, seen, f, ln, "RSA", "script", l, omit),
                b"gendsa" | b"dsaparam" => add(out, seen, f, ln, "DSA", "script", l, omit),
                b"dhparam" => add(out, seen, f, ln, "DH", "script", l, omit),
                b"ecparam" => add(out, seen, f, ln, "EC", "script", l, omit),
                _ => {}
            }
            for a in submatch_all(&OPENSSL_ALGO, m[2]) {
                let v = [a[2], a[3], a[4]].concat();
                let v = match v.iter().position(|&c| c == b':') {
                    Some(p) => v[..p].to_vec(),
                    None => v,
                };
                let lv = lower(&v);
                if v == b"ec"
                    || v == b"EC"
                    || lv.starts_with(b"p-")
                    || lv.starts_with(b"prime")
                    || lv.starts_with(b"secp")
                {
                    add(out, seen, f, ln, "EC", "script", l, omit);
                } else {
                    add(out, seen, f, ln, classify_api_arg(&v), "script", l, omit);
                }
            }
            continue;
        }
        // key: value pairs whose key names an algorithm setting
        if let Some(m) = submatch(&CFG_KEY, t) {
            if CFG_KEY_ALGO.is_match(m[1]) || TYPE_KEY.is_match(m[1]) {
                let mut fams = classify_list(m[2], true);
                if fams.is_empty() {
                    for r in submatch_all(&VAR_REF, m[2]) {
                        let k = [r[1], r[2], r[3]].concat();
                        if let Some(v) = consts.get(&k) {
                            fams.extend(classify_list(v, true));
                        }
                    }
                }
                for fam in fams {
                    add(out, seen, f, ln, fam, "config", l, omit);
                }
                continue;
            }
        }
        // other values: only distinctive tokens inside quoted strings
        for s in literals(l) {
            for fam in classify_list(&s, false) {
                add(out, seen, f, ln, fam, "config", l, omit);
            }
        }
    }
}

pub fn scan_keys(
    f: &FileData,
    out: &mut Vec<Finding>,
    seen: &mut HashSet<(usize, &'static str)>,
    omit: bool,
) {
    let lines = match &f.lines {
        Some(l) => l,
        None => return,
    };
    let text = join(lines, b"\n");
    let mut rest: &[u8] = &text;
    let line_of = |off: usize| count(&text[..off], b'\n') + 1;
    let mut off = 0usize;
    while let Some(i) = find(rest, b"-----BEGIN ") {
        let (blk, r2) = pem::decode(&rest[i..]);
        let start = off + i;
        let blk = match blk {
            Some(b) => b,
            None => {
                rest = &rest[i + 11..];
                off = start + 11;
                continue;
            }
        };
        let fam = pem::pem_family(&blk);
        let ev = [&b"-----BEGIN "[..], &blk.typ, b"-----"].concat();
        add(out, seen, f, line_of(start), fam, "keyfile", &ev, omit);
        let consumed = rest.len() - r2.len();
        rest = r2;
        off += consumed;
    }
    // OpenSSH public keys / authorized_keys lines
    for (i, l) in lines.iter().enumerate() {
        let t = fields(trim_space(l));
        if t.len() >= 2 && t[1].starts_with(b"AAAA") {
            add(
                out,
                seen,
                f,
                i + 1,
                classify(t[0], false),
                "keyfile",
                t[0],
                omit,
            );
        }
    }
}

// ---------- interprocedural wrappers ----------

static WRAP_DEF: LazyLock<HashMap<&'static str, Regex>> = LazyLock::new(|| {
    HashMap::from([
        ("py", re(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")),
        (
            "js",
            re(
                r"^(\s*)(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>|(?:static\s+|async\s+|get\s+)*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{\s*$)",
            ),
        ),
        ("go", re(r"^()func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(")),
        (
            "rs",
            re(r"^(\s*)(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)"),
        ),
        (
            "c",
            re(r"^()(?:static\s+|inline\s+)*[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*\([^;]*$"),
        ),
        (
            "java",
            re(
                r"^(\s*)(?:(?:public|private|protected|static|final|synchronized|abstract|default|override|suspend|open)\s+)*(?:fun\s+|[\w<>\[\],.? ]+\s+)([A-Za-z_]\w*)\s*\([^;]*$",
            ),
        ),
        (
            "cs",
            re(
                r"^(\s*)(?:(?:public|private|protected|internal|static|async|override|virtual|sealed|readonly)\s+)+[\w<>\[\],.?() ]+\s+([A-Za-z_]\w*)\s*\([^;]*$",
            ),
        ),
        (
            "php",
            re(r"^(\s*)(?:(?:public|private|protected|static)\s+)*function\s+([A-Za-z_]\w*)\s*\("),
        ),
        ("rb", re(r"^(\s*)def\s+(?:self\.)?([A-Za-z_]\w*[?!]?)")),
    ])
});

fn not_name(n: &[u8]) -> bool {
    matches!(
        n,
        b"if"
            | b"for"
            | b"while"
            | b"switch"
            | b"catch"
            | b"return"
            | b"main"
            | b"new"
            | b"function"
            | b"else"
            | b"do"
            | b"try"
            | b"sizeof"
            | b"constructor"
            | b"init"
            | b"__init__"
    )
}

struct Span {
    name: Vec<u8>,
    a: usize,
    b: usize,
}

fn defs(f: &FileData) -> Vec<Span> {
    let re = match WRAP_DEF.get(f.lang) {
        Some(r) => r,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for (i, l) in f.code.iter().enumerate() {
        let m = match submatch(re, l) {
            Some(m) => m,
            None => continue,
        };
        let name: &[u8] = m[2..]
            .iter()
            .find(|g| !g.is_empty())
            .copied()
            .unwrap_or(b"");
        if name.is_empty() || not_name(name) || name.len() < 3 {
            continue;
        }
        let end;
        if f.lang == "py" || f.lang == "rb" {
            let ind = m[1].len();
            let mut e = i;
            for k in i + 1..f.code.len() {
                let t = &f.code[k];
                if trim_space(t).is_empty() {
                    continue;
                }
                if indent_len(t) <= ind {
                    break;
                }
                e = k;
            }
            end = e;
        } else {
            end = body_end(f, i);
            if end == i && !contains(l, b"{") {
                continue; // declaration without body
            }
        }
        out.push(Span {
            name: name.to_vec(),
            a: i + 1,
            b: end + 1,
        });
    }
    out
}

static KEY_REF: LazyLock<Regex> = LazyLock::new(|| re(r"[\w./\-]+\.(crt|pem|key|cer|pub)\b"));

fn is_ident(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphanumeric()
}

pub fn wrapper_pass(ctx: &Ctx, all: &[Finding]) -> Vec<Finding> {
    let files = ctx.files;
    let omit = ctx.omit_evidence;
    let mut by_file: HashMap<&[u8], Vec<&Finding>> = HashMap::new();
    for x in all {
        by_file.entry(&x.file[..]).or_default().push(x);
    }
    let no: Vec<&Finding> = Vec::new();
    let mut file_spans: HashMap<usize, Vec<Span>> = HashMap::new();
    // project -> function -> family ("" = ambiguous)
    let mut func_fam: HashMap<Vec<u8>, HashMap<Vec<u8>, &'static str>> = HashMap::new();
    for (idx, f) in files.iter().enumerate() {
        if f.lines.is_none() || f.is_test || !WRAP_DEF.contains_key(f.lang) {
            continue;
        }
        let sp = defs(f);
        let ff = func_fam.entry(f.project.clone()).or_default();
        for d in &sp {
            let mut fams: Vec<&'static str> = Vec::new();
            for x in by_file.get(&f.rel[..]).unwrap_or(&no) {
                if (x.line > d.a && x.line <= d.b || x.line == d.a) && !fams.contains(&x.algorithm)
                {
                    fams.push(x.algorithm);
                }
            }
            if fams.len() != 1 {
                if fams.len() > 1 {
                    ff.insert(d.name.clone(), "");
                }
                continue;
            }
            let fam = fams[0];
            match ff.get(&d.name) {
                Some(old) if *old != fam => {
                    ff.insert(d.name.clone(), "");
                }
                _ => {
                    ff.insert(d.name.clone(), fam);
                }
            }
        }
        file_spans.insert(idx, sp);
    }
    let mut out = Vec::new();
    let mut call_re: HashMap<&[u8], Regex> = HashMap::new();
    for (p, m) in &func_fam {
        let mut names: Vec<String> = m
            .iter()
            .filter(|(_, fam)| !fam.is_empty())
            .map(|(n, _)| quote_meta(n))
            .collect();
        if !names.is_empty() {
            names.sort();
            call_re.insert(
                &p[..],
                re(&format!(r"(?:^|[^\w$])({})\s*\(", names.join("|"))),
            );
        }
    }
    // project -> key file basename -> family
    let rel_project: HashMap<&[u8], &[u8]> =
        files.iter().map(|f| (&f.rel[..], &f.project[..])).collect();
    let mut key_fam: HashMap<&[u8], HashMap<Vec<u8>, &'static str>> = HashMap::new();
    for x in all {
        if x.kind != "keyfile" {
            continue;
        }
        if let Some(p) = rel_project.get(&x.file[..]) {
            key_fam
                .entry(p)
                .or_default()
                .insert(base(&x.file).to_vec(), x.algorithm);
        }
    }
    for f in files {
        if (f.lang != "cfg" && f.lang != "sh") || f.lines.is_none() || f.is_test {
            continue;
        }
        let kf = match key_fam.get(&f.project[..]) {
            Some(k) => k,
            None => continue,
        };
        let mut seen: HashSet<(usize, &'static str)> = HashSet::new();
        for x in by_file.get(&f.rel[..]).unwrap_or(&no) {
            seen.insert((x.line, x.algorithm));
        }
        for (i, l) in f.code.iter().enumerate() {
            for m in KEY_REF.find_iter(l) {
                if let Some(fam) = kf.get(base(m.as_bytes())) {
                    add(&mut out, &mut seen, f, i + 1, fam, "config", l, omit);
                }
            }
        }
    }
    for (idx, f) in files.iter().enumerate() {
        let re = match call_re.get(&f.project[..]) {
            Some(r) => r,
            None => continue,
        };
        if f.lines.is_none() || f.is_test || !WRAP_DEF.contains_key(f.lang) {
            continue;
        }
        let def_line: HashSet<usize> = file_spans
            .get(&idx)
            .map(|v| v.iter().map(|d| d.a).collect())
            .unwrap_or_default();
        let dead = ctx.dead_ranges(f);
        let mut seen: HashSet<(usize, &'static str)> = HashSet::new();
        for x in by_file.get(&f.rel[..]).unwrap_or(&no) {
            seen.insert((x.line, x.algorithm));
        }
        let ff = func_fam.get(&f.project);
        for (i, l) in f.code.iter().enumerate() {
            let ln = i + 1;
            if def_line.contains(&ln) || dead.contains(&ln) || is_import(l, f.lang) {
                continue;
            }
            if f.rel.ends_with(b".h") || f.rel.ends_with(b".hpp") {
                continue;
            }
            for c in re.captures_iter(l) {
                let g = c.get(1).unwrap();
                let name = g.as_bytes();
                let pre = trim_right_set(&l[..g.start()], b" \t*&");
                if f.lang != "py"
                    && f.lang != "rb"
                    && f.lang != "js"
                    && !pre.is_empty()
                    && is_ident(pre[pre.len() - 1])
                    && !pre.ends_with(b"return")
                    && !pre.ends_with(b"await")
                    && !pre.ends_with(b"new")
                {
                    continue; // "Type name(" = a declaration
                }
                let fam = ff.and_then(|m| m.get(name)).copied().unwrap_or("");
                add(&mut out, &mut seen, f, ln, fam, "wrapper", l, omit);
            }
        }
    }
    out
}
