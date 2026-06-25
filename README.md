# app-scan-cli
Android App Reconnaissance & Profile Analysis CLI  
v5.6.1 — Managed Toolset + Root Rule Packs + Full-fidelity HTML Report + Optional adb Dynamic Analysis

## Install

```bash
pip install -e ".[dev]"
```

## Quick Start

```bash
# Initialize data directory, rules/app-scan-cli.db, and download tools into ./tools
app-scan-cli init

# Sync SDK rules from LibChecker-Rules
app-scan-cli sync --type sdk

# Explicitly check and update the project-local toolset
app-scan-cli sync --update-tools

# Scan an APK
app-scan-cli scan sample.apk

# Scan with an extra package whitelist rule
app-scan-cli scan sample.apk --whitelist com.vendor.sdk.*

# Scan with profile and adb dynamic analysis
app-scan-cli scan sample.apk --profile cheat-analysis --profile game-security --dynamic --dynamic-depth standard
```

## Commands

| Command | Description |
|---------|-------------|
| `scan` | Scan APK/AAB for reconnaissance |
| `init` | Initialize runtime data, rule database, and download dex2jar, Apktool, smali, jadx |
| `sync` | Sync rules; tools update only with `--update-tools` or `--type tools` |
| `doctor` | Check environment & tools |
| `profile` | List/show profile definitions |
| `report` | Render/manage reports |

The common baseline includes manifest, permissions, components, SDKs, network
assets, secrets, cryptography/encoding, WebView, protection, app type, dynamic
code loading, command execution, TLS bypass, Native Hook/injection, and privacy
API indicators. Findings include evidence and remediation guidance.

v5.6.1 keeps built-in rule and feature-library assets in the root `rules/`
directory as flat JSON/DB files. `rules/app-scan-cli.db` is the default
distributed SDK/AppType rule database, so moving the project to another machine
does not lose the shipped rule library. Package-name whitelist filtering
supports `*` wildcards; built-in Android and mainstream SDK prefixes are enabled
by default, custom rules live in `data/config/package-whitelist.txt`, and
one-off rules can be added per scan with `--whitelist`.
