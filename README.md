# app-scan-cli
Android App Reconnaissance & Profile Analysis CLI  
V5 — Common Baseline + Profile Enhancement Pack

## Install

```bash
pip install -e ".[dev]"
```

## Quick Start

```bash
# Initialize data directory
app-scan-cli init

# Sync SDK rules from LibChecker-Rules
app-scan-cli sync --type sdk

# Scan an APK
app-scan-cli scan sample.apk

# Scan with profile
app-scan-cli scan sample.apk --profile cheat-analysis --profile game-security --dynamic
```

## Commands

| Command | Description |
|---------|-------------|
| `scan` | Scan APK/AAB for reconnaissance |
| `init` | Initialize data directory & database |
| `sync` | Sync rules (sdk, apptype, profiles) |
| `doctor` | Check environment & tools |
| `profile` | List/show profile definitions |
| `report` | Render/manage reports |
