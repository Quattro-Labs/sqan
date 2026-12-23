<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="sqan" width="322">
  </picture>
</p>

<p align="center"><b>Post-quantum cryptographic discovery and assessment.</b><br>Find the cryptography a quantum computer will break, and tell classic from hybrid from post-quantum.</p>

sqan is a post-quantum cryptographic discovery and assessment tool. It scans a repository and lists every place that uses RSA, DSA, Diffie-Hellman, elliptic curves (ECDH, ECDSA) or Curve25519/448 (X25519, Ed25519). It looks in source code, config files, scripts, key and certificate files, and infrastructure-as-code. A large quantum computer can break all of these algorithms, and this inventory is the first step of every post-quantum migration.

- **One binary.** No Docker, no Python, no install step. Download it and run it.
- **Offline and read-only.** No network, no telemetry, no cloud credentials. It only reads files.
- **Built for CI.** SARIF for GitHub code scanning, CycloneDX CBOM for auditors, baselines so existing findings don't block builds.
- **Fast.** 0.15 s for a 1,588-file Python environment on an Apple M3.

**Contents:** [Install](#install) · [Scan](#scan) · [What it flags](#what-it-flags) · [CI](#use-it-in-ci) · [Baselines](#existing-projects-fail-only-on-new-findings) · [Options](#options-and-exit-codes) · [Accuracy](#accuracy) · [Safety](#safety) · [Limits](#limits) · [License](#license)

## Install

```sh
pip install sqan
```

This installs the same native program for Linux, macOS or Windows (x86-64 and ARM64); Python is only the installer.

Or download the file for your machine from [Releases](../../releases), plus `SHA256SUMS`:

| Machine | File |
|---|---|
| Linux x86-64 / ARM64 (glibc) | `sqan_linux_amd64` / `sqan_linux_arm64` |
| macOS Intel / Apple Silicon | `sqan_darwin_amd64` / `sqan_darwin_arm64` |
| Windows x86-64 / ARM64 | `sqan_windows_amd64.exe` / `sqan_windows_arm64.exe` |

macOS and Linux:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing     # expect: sqan_darwin_arm64: OK
chmod +x sqan_darwin_arm64
sudo mv sqan_darwin_arm64 /usr/local/bin/sqan
sqan -version
```

Windows: compare `Get-FileHash sqan_windows_amd64.exe` with the line in `SHA256SUMS`, rename the file to `sqan.exe`, and put it in a folder on your `PATH`.

From source (Rust 1.100 or newer): `cargo install --git https://github.com/Quattro-Labs/sqan`.

## Scan

sqan has two modes. Run both on the root of your repository:

```sh
sqan .        # code mode: source code, configs, scripts, key and certificate files
sqan iac .    # IaC mode: Terraform, CloudFormation, Bicep/ARM, Kubernetes/Helm, Pulumi
```

Example: a small project with a Python signing module, an nginx config, a certificate, a key-rotation script and Terraform.

**Code mode** prints one finding per line: file and line, algorithm, how it was found, and the code.

```
$ sqan .
app/signing.py:5  RSA  api      return rsa.generate_private_key(public_exponent=65537, key_size=3072)
app/signing.py:9  EC   api      return ec.generate_private_key(ec.SECP256R1())
certs/shop.crt:1  RSA  keyfile  -----BEGIN CERTIFICATE-----
deploy/nginx.conf:4  EC   config   ssl_ecdh_curve      X25519:prime256v1;
deploy/nginx.conf:4  ED   config   ssl_ecdh_curve      X25519:prime256v1;
deploy/rotate.sh:2  RSA  script   ssh-keygen -t rsa -b 4096 -f deploy_key -N ""
infra/main.tf:2  RSA  config   customer_master_key_spec = "RSA_3072"

7 quantum-vulnerable findings | Elliptic curve (ECDH/ECDSA): 2 | Curve25519/448 (X25519, Ed25519): 1 | RSA: 4
```

**IaC mode** prints one crypto setting per line: file and line, verdict, resource, setting and value, and where the value came from.

```
$ sqan iac .
infra/main.tf:2  qv                     aws_kms_key.release_signing customer_master_key_spec = RSA_3072  (direct)
infra/main.tf:7  pq                     aws_kms_key.attestation customer_master_key_spec = ML_DSA_65  (direct)
infra/main.tf:16  pq-hybrid-with-classic aws_lb_listener.web ssl_policy = ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09  (direct)
infra/main.tf:19  qv                     aws_lb_listener.api ssl_policy = ELBSecurityPolicy-2016-08  (default)

4 IaC crypto findings | qv: 2 | pq-hybrid-with-classic: 1 | pq: 1
```

The last line is worth a look: the `api` listener sets no `ssl_policy`, so sqan applies the Terraform provider's documented default, a classic-only policy.

## What it flags

### Code mode

Algorithms: **RSA**, **DSA**, **DH** (finite-field Diffie-Hellman), **EC** (ECDH, ECDSA on NIST and Brainpool curves), **ED** (X25519, X448, Ed25519, Ed448). Post-quantum and symmetric algorithms (ML-KEM, ML-DSA, SLH-DSA, AES, ChaCha20, SHA-2/3, HMAC) are not flagged.

| Where | What |
|---|---|
| Source code: Python, JavaScript/TypeScript, Go, Java, Kotlin, Scala, C/C++, Rust, C#, PHP, Ruby, Swift | key generation, signing, key exchange, JWT RS256/ES256, SSH and TLS client setup |
| Config files: nginx, Apache, HAProxy, Caddy, Traefik, OpenSSH, OpenSSL, IPsec (strongSwan, Libreswan), WireGuard, YAML, `.env`, Terraform | cipher suites, TLS groups and curves, DH parameters, key types, IPsec proposals |
| Key and certificate files: `.pem`, `.crt`, `.cer`, `.key`, `.pub`, `.csr` | the real key algorithm, parsed from the file |
| Shell scripts, Makefiles, Dockerfiles | `openssl genrsa`, `ssh-keygen -t rsa` and similar commands |

The third column says how the finding was made:

| Kind | Meaning |
|---|---|
| `api` | a direct call to a crypto API with a vulnerable algorithm |
| `wrapper` | a call to one of your own functions that uses vulnerable crypto inside |
| `inferred` | the algorithm follows from the key or object passed in, not from a name on this line |
| `constant` | an algorithm or curve name in a constant used for crypto |
| `runtime` | the algorithm comes from a variable, config value or environment variable |
| `config` | a setting in a config file |
| `keyfile` | a key or certificate file |
| `script` | a command in a shell script |

### IaC mode

Settings it reads: KMS, Key Vault and Cloud KMS key types; certificate key algorithms (ACM, Private CA, Key Vault, cert-manager, including cert-manager objects written in Terraform with `kubernetes_manifest` or `kubectl_manifest`); TLS policies of AWS load balancers, CloudFront, API Gateway and Transfer Family, Azure Application Gateway and Front Door, and Google Cloud load balancers; Cloud DNS DNSSEC algorithms; SSH keys; Terraform `tls_private_key`. Values are resolved through variables (including `optional()` defaults in a variable's type), `.tfvars`, local modules, parameters and overrides.

Terraform details:

- When a value depends on a condition sqan cannot resolve, for example `each.value.protocol`, the value is still reported, and the reason says which condition it depends on.
- Modules from the registry or git are not downloaded or read. A value passed to one is reported only when the value names one crypto setting by itself, such as `ECC_NIST_P256` or `ELBSecurityPolicy-TLS13-1-2-2021-06`.
- A local module that is never created with its inputs (for example `for_each` over an empty default) is read on its own, with its own defaults.
- Each Terraform finding names the provider version it was made for: the version in `.terraform.lock.hcl`, else the `required_providers` constraint, else "not pinned". When a default comes from the provider itself, not from the cloud service, sqan checked it in the provider source for a range of major versions. If the lock file pins a version outside that range, the finding is `unknown`.

Every setting gets one verdict:

| Verdict | Meaning | Fails the build with `-fail` |
|---|---|---|
| `qv` | quantum-vulnerable: classic algorithms only | yes |
| `pq-hybrid-with-classic` | offers post-quantum key exchange but still accepts classic-only clients | yes |
| `pq` | post-quantum only | no |
| `not-applicable` | not public-key crypto, for example a symmetric KMS key | no |
| `unknown` | the provider's documentation does not say what the value means; sqan does not guess | no |

The value in brackets says where it came from: `direct` (written in the resource), `variable`, `module`, `override`, or `default` (not set, so the provider's documented default applies). In JSONL, SARIF and CBOM output, every finding carries the link to the documentation behind its verdict.

## Use it in CI

### GitHub Actions

sqan is a GitHub Action. No Docker image is involved. On each run the Action:

1. picks the release file for the runner (Linux, macOS or Windows; x86-64 or ARM64),
2. downloads it from this repository's Releases with `gh release download`,
3. checks it against `SHA256SUMS` and stops if the hash does not match,
4. scans, writes SARIF files, and prints the findings in the job summary.

Add `.github/workflows/sqan.yml` to your repository:

```yaml
name: sqan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write    # needed to upload SARIF to the Security tab
jobs:
  sqan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Quattro-Labs/sqan@v0.5.0
        with:
          version: v0.5.0
          mode: both          # code | iac | both
          fail: 'true'        # fail the job on findings not in the baseline
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        if: always()
        with:
          sarif_file: sqan.sarif
          category: sqan-code
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        if: always()
        with:
          sarif_file: sqan-iac.sarif
          category: sqan-iac
```

| Input | Default | Meaning |
|---|---|---|
| `version` | (required) | release tag to download, e.g. `v0.5.0` |
| `path` | `.` | folder to scan |
| `mode` | `both` | `code`, `iac` or `both` |
| `fail` | `false` | `true` fails the job when there are findings not in the baseline |
| `baseline` | | baseline file for code mode |
| `iac-baseline` | | baseline file for IaC mode |
| `sarif` | `sqan.sarif` | SARIF path for code mode; IaC mode writes `sqan-iac.sarif` |

### GitLab CI, Azure DevOps, Jenkins or any shell

Download the binary, verify it, run it. Exit code 3 fails the step.

```yaml
# .gitlab-ci.yml
sqan:
  image: debian:bookworm-slim
  script:
    - apt-get update -qq && apt-get install -y -qq curl ca-certificates
    - curl -fsSLO https://github.com/Quattro-Labs/sqan/releases/download/v0.5.0/sqan_linux_amd64
    - curl -fsSLO https://github.com/Quattro-Labs/sqan/releases/download/v0.5.0/SHA256SUMS
    - sha256sum -c SHA256SUMS --ignore-missing
    - chmod +x sqan_linux_amd64
    - ./sqan_linux_amd64 -fail .
    - ./sqan_linux_amd64 iac -fail .
```

The Linux binaries need glibc, so use a Debian, Ubuntu or similar image, not Alpine.

## Existing projects: fail only on new findings

A large codebase will have many findings on day one. Record them once, commit the baseline files, and fail only on new ones:

```sh
sqan -write-baseline sqan.baseline.jsonl .
sqan iac -write-baseline sqan-iac.baseline.jsonl .
git add sqan.baseline.jsonl sqan-iac.baseline.jsonl

sqan -baseline sqan.baseline.jsonl -fail .
sqan iac -baseline sqan-iac.baseline.jsonl -fail .
```

In the Action, set `baseline: sqan.baseline.jsonl` and `iac-baseline: sqan-iac.baseline.jsonl`. Findings are matched by content, not by line number, so moving code around does not create new findings. Delete a line from a baseline file to make that finding count again.

## Options and exit codes

```
sqan [options] <dir>
sqan iac [options] <dir>
```

| Option | Modes | Meaning |
|---|---|---|
| `-format text\|jsonl\|sarif\|cbom` | both | output format (default `text`); `cbom` is CycloneDX 1.6 |
| `-fail` | both | exit 3 if any finding is reported after the baseline is applied |
| `-baseline FILE` | both | do not report findings listed in FILE |
| `-write-baseline FILE` | both | save all current findings to FILE and exit 0 |
| `-no-evidence` | both | leave source lines and values out of the output |
| `-max-files N`, `-max-bytes N` | code | stop after N files or N bytes (defaults 500,000 and 4 GiB) |
| `-version` | code | print the version |

| Exit code | Meaning |
|---|---|
| `0` | scan finished |
| `1` | the folder does not exist |
| `2` | unknown option or bad value |
| `3` | `-fail` was set and there are findings |

`sqan -h` and `sqan iac -h` print the full help.

## Accuracy

Measured on blind test sets: cases written by a separate author and kept away from sqan's developers until the scanner was frozen, with the pass rules written down before the run.

| | Precision | Recall | F1 | Best other post-quantum scanner (F1) |
|---|---|---|---|---|
| Code, configs, keys (213 labeled uses) | 0.96 | 0.71 | 0.82 | 0.40 |
| Infrastructure-as-code (61 labeled settings) | 0.98 | 0.85 | 0.91 | 0.47 |

When sqan flags something, it is right 96 to 98% of the time. It finds 71 to 85% of what is there. Recall by kind of use, so you know where it is weak:

| Code (blind2) | Found | | IaC (blind_iac) | Found |
|---|---|---|---|---|
| config settings | 51 of 58 | | written in the resource | 32 of 33 |
| direct API calls | 29 of 39 | | variable or `.tfvars` | 8 of 11 |
| key files | 10 of 14 | | provider default | 7 of 10 |
| calls through your own wrapper functions | 58 of 88 | | override file | 3 of 5 |
| algorithm chosen at runtime | 4 of 14 | | module | 2 of 2 |

The benchmark is in [`benchmark/`](benchmark/): the method and its dated rules, the labeled test sets, every tool's raw output, and `benchmark/harness/reproduce.sh`, which recomputes all of these numbers with one command.

## Safety

sqan is meant to run on code you don't trust, such as pull requests from strangers.

- Never executes, builds or installs anything from the scanned folder.
- No network access, ever.
- Never follows symlinks; skips devices and pipes; caps file size, line length and file count.
- Redacts passwords, tokens and key material from its output.
- Pinned toolchain and dependencies; every release ships SHA-256 checksums and GitHub build provenance attestations (`gh attestation verify <file> --repo Quattro-Labs/sqan`).

Details: [SECURITY.md](SECURITY.md).

## Limits

- It scans files in a repository. Live servers, cloud accounts and compiled binaries are out of scope.
- It does not scan inside third-party libraries, only how your code calls them.
- Algorithms picked at runtime from external input are often missed.
- IaC covers AWS, Azure, Google Cloud, Kubernetes and the Terraform `tls` provider. Oracle Cloud, IBM Cloud and Alibaba Cloud are not covered.

## License

[PolyForm Shield 1.0.0](LICENSE.md): free to use, read, modify and share for any purpose, including at work, but not to build a competing product or to resell it. Third-party crates: [THIRD_PARTY.md](THIRD_PARTY.md). The benchmark in `benchmark/` is under [CC BY 4.0](benchmark/LICENSE-BENCHMARK-CC-BY-4.0.txt).
