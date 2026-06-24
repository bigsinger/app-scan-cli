# app-scan-cli
Android App Reconnaissance & Profile Analysis CLI  
V5.3 — Managed Toolset + Package Whitelist + Full-fidelity HTML Report + Profile Enhancement Pack

## Install

```bash
pip install -e ".[dev]"
```

## Quick Start

```bash
# Initialize data directory and download tools into ./tools
app-scan-cli init

# Sync SDK rules from LibChecker-Rules
app-scan-cli sync --type sdk

# Explicitly check and update the project-local toolset
app-scan-cli sync --update-tools

# Scan an APK
app-scan-cli scan sample.apk

# Scan with an extra package whitelist rule
app-scan-cli scan sample.apk --whitelist com.vendor.sdk.*

# Scan with profile
app-scan-cli scan sample.apk --profile cheat-analysis --profile game-security --dynamic
```

## Commands

| Command | Description |
|---------|-------------|
| `scan` | Scan APK/AAB for reconnaissance |
| `init` | Initialize data/database and download dex2jar, Apktool, smali, jadx |
| `sync` | Sync rules; tools update only with `--update-tools` or `--type tools` |
| `doctor` | Check environment & tools |
| `profile` | List/show profile definitions |
| `report` | Render/manage reports |

The common baseline includes manifest, permissions, components, SDKs, network
assets, secrets, cryptography/encoding, WebView, protection, app type, dynamic
code loading, command execution, TLS bypass, Native Hook/injection, and privacy
API indicators. Findings include evidence and remediation guidance.

V5.3 adds package-name whitelist filtering with `*` wildcard support. Built-in
Android and mainstream SDK prefixes are enabled by default; custom rules live in
`data/config/package-whitelist.txt` or can be added per scan with `--whitelist`.
