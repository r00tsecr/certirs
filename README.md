# Certipy - AD CS Attack & Enumeration Toolkit

![Rust](https://img.shields.io/badge/rust-1.75+-orange.svg)
![License](https://img.shields.io/github/license/r00tsecr/certirs)
![CI](https://github.com/r00tsecr/certirs/actions/workflows/ci.yml/badge.svg)

**Certipy** is a powerful offensive and defensive toolkit for enumerating and abusing Active Directory Certificate Services (AD CS). It helps red teamers, penetration testers, and defenders assess AD CS misconfigurations - including full support for identifying and exploiting all known **ESC1-ESC17** attack paths.

The CLI is the Rust binary built from this repository (`cargo build --release`).

> [!WARNING]
> Use only in environments where you have explicit authorization. Unauthorized use may be illegal.

---

## 🔍 Features

* 🔎 Discover Certificate Authorities and Templates
* 🚩 Identify misconfigurations
* 🔐 Request and forge certificates
* 🎭 Perform authentication using certificates
* 📡 Relay NTLM authentication to AD CS HTTP(S)/RPC endpoints
* 🗝️ Support for Shadow Credentials, Golden Certificates, and Certificate Mapping Attacks
* 🧰 And much more!

---

## 📚 Full Wiki & Documentation

Read the full **step-by-step usage guide**, including installation, vulnerability explanations, examples, and mitigations in the [📘 Certipy Wiki](https://github.com/ly4k/Certipy/wiki).

---

## ⚙️ Installation

Build the shipped Rust CLI:

```bash
cargo build --release
./target/release/certipy --help
```

A push to `main` publishes the [continuous prerelease](https://github.com/r00tsecr/certirs/releases/tag/continuous). A version tag (`v1.2.3` or `1.2.3`) publishes a stable release on the [release page](https://github.com/r00tsecr/certirs/releases). Each release contains:

| File | Contents |
| --- | --- |
| `certipy-linux-x86_64.tar.gz` | Linux x86_64 `certipy` |
| `certipy-linux-aarch64.tar.gz` | Linux aarch64 `certipy` |
| `certipy-windows-x86_64.exe` | Windows x86_64 executable |
| `SHA256SUMS` | SHA-256 checksums of those files |

```bash
curl -LO https://github.com/r00tsecr/certirs/releases/download/continuous/certipy-linux-x86_64.tar.gz
tar -xzf certipy-linux-x86_64.tar.gz
./certipy --help
```

The binary exposes the original actions: `account`, `auth`, `ca`, `cert`, `find`, `parse`, `forge`, `relay`, `req`, `shadow`, and `template`.

Offline examples:

```bash
# Forge a certificate with UPN/DNS/SID identities
certipy forge --upn administrator@corp.local --dns dc.corp.local --sid S-1-5-21-1-2-3-500 --out forged.pfx

# Inspect identities and convert formats
certipy cert --pfx forged.pfx

# Offline template analysis from BOF/registry dumps
certipy parse tests/fixtures/esc1.bof --stdout --vulnerable --sids S-1-5-21-1-2-3-1104 --published ESC1Template
```

---

## 🚀 Quick Start

See the [Quick Start Guide](https://github.com/ly4k/Certipy/wiki/05-%E2%80%90-Usage) for a quick overview of the most common commands and usage examples.

---

## 🎯 Supported AD CS Vulnerabilities

Certipy supports detection and exploitation of AD CS vulnerabilities across the full range of ESC1-ESC17.

For detailed explanations and exploitation steps, refer to the [Certipy Wiki](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation).

---

## 📎 Resources

See the [Resources](https://github.com/ly4k/Certipy/wiki/03-%E2%80%90-Resources) for selection of key resources related to AD CS security.

---

## 🤝 Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on reporting issues, improving documentation, or submitting pull requests.

---

## 🌟 Sponsors

Thanks to these generous sponsors for supporting the development of this project. Your contributions help sustain ongoing work and improvements.

<!-- sponsors --><a href="https://github.com/mxrch"><img src="https:&#x2F;&#x2F;github.com&#x2F;mxrch.png" width="60px" alt="User avatar: mxrch" /></a><!-- sponsors -->

---

## 👤 Author

Developed by [@ly4k](https://github.com/ly4k), with valuable contributions from the community.

---

## 📘 Wiki

📖 Visit the [**Certipy Wiki**](https://github.com/ly4k/Certipy/wiki) for detailed documentation, usage examples, ESC vulnerability breakdowns, and mitigation advice.
