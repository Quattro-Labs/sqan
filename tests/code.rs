//! Code mode: one small file per library or config format, with the exact findings expected.

use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let d = std::env::temp_dir().join(format!("sqan-code-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TempDir(d)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Scans one file and compares "line family" pairs, sorted.
fn check(test: &str, file: &str, text: &str, want: &[&str]) {
    let d = TempDir::new(test);
    std::fs::write(d.0.join(file), text).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_sqan"))
        .arg(&d.0)
        .output()
        .unwrap();
    assert!(o.status.success());
    let out = String::from_utf8(o.stdout).unwrap();
    let mut got: Vec<String> = out
        .lines()
        .filter_map(|l| {
            let r = l.strip_prefix(&format!("{file}:"))?;
            let mut w = r.split_whitespace();
            Some(format!("{} {}", w.next()?, w.next()?))
        })
        .collect();
    got.sort();
    assert_eq!(got, want, "{file}\n{out}");
}

#[test]
fn c_public_functions_and_libraries() {
    let text = "void make_keys(void) {
  EVP_PKEY *a = EVP_RSA_gen(2048);
  crypto_sign_keypair(pk, sk);
  crypto_box_easy(c, m, n, nonce, pk, sk);
  mbedtls_rsa_gen_key(&r, f, p, 2048, 65537);
  mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, &k, f, p);
  size_t n = crypto_sign_ed25519_bytes();
  crypto_secretbox_easy(c, m, n, nonce, k);
}
static void never_called(void) {
  EVP_PKEY *b = EVP_RSA_gen(2048);
}
";
    let want = ["2 RSA", "3 ED", "4 ED", "5 RSA", "6 EC"];
    check("c", "keys.c", text, &want);
}

#[test]
fn rust_names_follow_the_import() {
    let text = "use ed25519_dalek::SigningKey;
use p256::ecdsa::{SigningKey as EcKey, VerifyingKey};
use x25519_dalek::EphemeralSecret;
pub fn f() {
    let a = SigningKey::generate(&mut rng);
    let b = EcKey::random(&mut rng);
    let c = EphemeralSecret::random_from_rng(rng);
    let d = Header::new(Algorithm::RS256);
    let e = Header::new(Algorithm::HS256);
}
";
    check("rs", "a.rs", text, &["5 ED", "6 EC", "7 ED", "8 RSA"]);
    let pq = "use ml_dsa::SigningKey;
pub fn f() {
    let a = SigningKey::new(seed);
}
";
    check("rs-pq", "a.rs", pq, &[]);
}

#[test]
fn python_ecdsa_is_not_ed25519() {
    let text = "from ecdsa import SigningKey, NIST256p
k = SigningKey.generate(curve=NIST256p)
j = SigningKey.generate()
";
    check("py-ecdsa", "a.py", text, &["2 EC", "3 EC"]);
    let nacl = "from nacl.signing import SigningKey
k = SigningKey.generate()
";
    check("py-nacl", "a.py", nacl, &["2 ED"]);
}

#[test]
fn js_noble_curves() {
    let text = "import { ed25519 } from '@noble/curves/ed25519.js';
import { p256 as nist } from '@noble/curves/nist.js';
import * as secp from '@noble/secp256k1';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
export const a = ed25519.sign(m, k);
export const b = nist.getPublicKey(k);
export const c = secp.getSharedSecret(k, p);
export const d = ml_kem768.keygen();
";
    check("js", "a.mts", text, &["5 ED", "6 EC", "7 EC"]);
}

#[test]
fn go_nacl_box() {
    let text = "package a
import (
\t\"golang.org/x/crypto/nacl/box\"
)
func F() {
\tp, s, _ := box.GenerateKey(rand.Reader)
}
";
    check("go", "a.go", text, &["6 ED"]);
    let other = "package a
import \"example.com/ui/box\"
func F() {
\tbox.Open(1)
}
";
    check("go-other", "a.go", other, &[]);
}

#[test]
fn java_php_ruby_libraries() {
    let java = "class A { void f() {
  Algorithm a = Algorithm.RSA256(pub, priv);
  Algorithm b = Algorithm.ECDSA256(pub, priv);
  Algorithm c = Algorithm.HMAC256(secret);
}}
";
    check("java", "A.java", java, &["2 RSA", "3 EC"]);
    let php = "<?php
$a = RSA::createKey(2048);
$b = EC::createKey('Ed25519');
$c = EC::createKey('secp256r1');
";
    check("php", "a.php", php, &["2 RSA", "3 ED", "4 EC"]);
    let rb = "a = RbNaCl::SigningKey.generate
b = Ed25519::SigningKey.generate
c = RbNaCl::SecretBox.new(k)
";
    check("rb", "a.rb", rb, &["1 ED", "2 ED"]);
}

#[test]
fn swift_cryptokit_and_security() {
    let text = "import CryptoKit
let a = P256.Signing.PrivateKey()
let b = Curve25519.KeyAgreement.PrivateKey()
let c = [kSecAttrKeyType: kSecAttrKeyTypeRSA]
let d = SecKeyCreateSignature(k, .ecdsaSignatureMessageX962SHA256, m, nil)
let e = try MLKEM768.PrivateKey()
let f = SymmetricKey(size: .bits256)
";
    check("swift", "a.swift", text, &["2 EC", "3 ED", "4 RSA", "5 EC"]);
}

#[test]
fn config_formats() {
    let make = "certs:
\topenssl ecparam -name prime256v1 -genkey -out k.pem
\tssh-keygen -t rsa -f k
";
    check("make", "Makefile", make, &["2 EC", "3 RSA"]);
    let caddy = "example.com {
  tls {
    curves x25519mlkem768 x25519
    key_type p256
  }
}
";
    check("caddy", "Caddyfile", caddy, &["3 ED", "4 EC"]);
    let ipsec = "conn a
  ike=aes256-sha256-modp2048!
  esp=aes256gcm16-ecp256,aes256gcm16-x25519
  ike=aes256-sha256-x25519-ke1_mlkem768
";
    check("ipsec", "ipsec.conf", ipsec, &["2 DH", "3 EC", "3 ED"]);
    let wg = "[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
PresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
";
    check("wg", "wg0.conf", wg, &["2 ED", "4 ED"]);
    let traefik = "tls:
  curvePreferences: [CurveP256]
acme:
  keyType: EC256
";
    check("traefik", "traefik.yml", traefik, &["2 EC", "4 EC"]);
    let docker = "FROM debian
RUN openssl req -x509 -newkey rsa:2048 -out c.pem
";
    check("docker", "Dockerfile.prod", docker, &["2 RSA"]);
}
