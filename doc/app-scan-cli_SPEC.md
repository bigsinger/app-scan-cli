# app-scan-cli SPEC v5.6.1：通用基线 + Profile 增强包的安卓 App 侦察画像与专题分析 CLI

> **版本**：v5.6.1
> **项目名称**：`app-scan-cli`  
> **定位**：面向 APK / AAB / APKS / XAPK / APKM 的本地优先安卓 App 侦察画像、风险线索归因、专题 Profile 分析 CLI  
> **核心原则**：**通用基线必扫，Profile 只做追加、加权、编排、解释，不替代通用检测**  
> **开发语言**：Python 3.11+  
> **首发平台**：Windows，代码兼容 macOS / Linux  
> **输出格式**：JSON + HTML；仅大体量全量字符串等内容使用相对路径附件，后续可扩展 Markdown / SARIF / CSV
> **默认模式**：静态分析；动态分析必须显式使用 `--dynamic` 启用  
> **适用对象**：安全分析师、移动安全产品团队、反外挂团队、隐私合规团队、竞品与 SDK 研究团队、AI 编程助手开发任务输入

---

## 0. 文档目标

本文档用于指导 AI 编程助手或开发人员构建和维护 `app-scan-cli`。v5.6.1 在 V5.5 的图标/签名、SDK 聚合、异常结构洞察和涉诈画像基础上，继续完成规则/特征库根目录集中管理、adb 动态分析接入、默认规则数据库随仓库分发，以及报告原始值展示约束固化。

1. 报告目录必须支持二级、三级层级，便于查看完整扫描结构。
2. 通用基线扫描必须足够丰富，不得因选择 Profile 而丢失基础维度。
3. Profile 不是简单标签，而是扫描计划、规则包、权重、摘要、解释模板、报告章节的组合。
4. 报告原型必须吸收早期 `report-prototype.html` 的基础信息、签名、权限、组件、文件清单、SDK、加固、域名、明文字符串、App 类型等展示内容。
5. 外挂分析、游戏安全、隐私合规、金融、电商、社交、直播、Hybrid、SDK 供应链等常见 Profile 必须有明确侧重点。
6. 每个风险或线索必须输出统一 `Finding`，并提供证据链 `Evidence`、置信度、规则 ID、来源位置、建议。

### 0.1 v5.6.1 变更摘要

- 规则与特征库集中到根目录 `rules/`，仅保留平铺 JSON/DB 规则资产文件；包内不再保留散落规则数据文件。
- 默认白名单、官方 SDK 前缀、内置 SDK、加固、加解密、代码安全、二次打包、涉诈画像、AppType 规则均从 `rules/*.json` 加载，默认 SDK 规则库从 `rules/app-scan-cli.db` 加载。
- `scan` 新增 `--dynamic-depth basic|standard|deep` 和 `--adb`，`--dynamic` 显式启用时通过 adb 安装、启动、采集进程、logcat、网络快照和 dumpsys。
- HTML 报告新增“动态分析 / adb 运行时采集”版块，动态日志、网络快照和 dumpsys 使用相对路径附件。
- 报告来源名移除旧版带星号语义，改为 `DEX 字符串池`、`Native 字符串池`，避免被理解为文件名脱敏。
- 新增 `doc/开发规范与验收标准.md`，将当前检测方法、报告展示和验收命令固化为后续变更基线。

### 0.2 V5.5 变更摘要

- App 图标解析优先使用 `aapt2 dump badging` 的 `application-icon-*`，并过滤 1×1/极小占位图；解决 manifest 指向占位图但实际图标在其他资源路径的问题。
- 签名解析增强 apksigner 输出，报告展示整体验证状态、V1/V2/V3/V3.1/V4、签名者数量、证书 SHA-256/SHA-1/MD5、公钥 SHA-256、key 算法/位数和失败原因。
- 三方 SDK 检测改为包名前缀聚合输出，Android/Jetpack/Kotlin/Material 等官方开发库不进入三方 SDK 画像，避免 `R.anim/R.attr/R.bool` 等重复噪声。
- 新增 `anti_analysis_insights` 异常结构 / 反侦察洞察维度，识别乱码/噪声文件名、重复 ZIP 条目、文件/目录同名冲突、ZIP 加密标志和签名/清单结构异常。
- 新增 `fraud_risk` 涉诈 / 灰产风险画像维度，综合金融/投资语义、品牌/包名错配、敏感资料采集、Hybrid 承载和反分析结构做研判线索。
- 新增本地单页 HTML SDK 规则编辑器，配套 `sdk-rules editor/export/import` 命令，功能模块与扫描流程解耦。
- HTML 报告主题切换按钮固定在右上角，默认暗色主题。

### 0.3 V5.4 变更摘要

- 基本信息与报告头部新增 App 图标展示；图标从 Manifest / resources / res/mipmap / res/drawable 静态提取，并作为 `assets/app-icon.*` 相对路径附件交付。
- 所有文件大小展示统一格式：不足 KB 使用 B，不足 MB 使用 KB，不足 GB 使用 MB，超过或等于 GB 使用 GB。
- 新增 `repackaging` 二次打包 / 签名绕过检测维度，覆盖 `libSignatureKiller.so`、ApkSignatureKillerEx URL、`PmsHookApplication`、`cc.binmt.signature`、内嵌原始 APK、PackageManager 签名查询 Hook 组合等线索。
- 三方 SDK 识别新增内置规则集，数据库规则继续生效；内置规则补充 ApkSignatureKillerEx、Cydia Substrate、Dobby、Frida Gadget、Xposed、SandHook、VirtualApp、主流广告/推送/统计/支付/地图/跨端框架 SDK。
- 明文字符串报告移除重复的“命中内容”列，仅保留“原始内容”。
- 四大组件 Activity / Service / Receiver / Provider 增加可点击子章节锚点，左侧目录可直接跳转。
- 文件清单对超高文件数量样本输出异常结构 Finding，用于识别拖慢静态分析或隐藏载荷的反侦察线索。
- 新增 `doc/维护文档.md`，说明版本发布、规则维护、SDK 规则录入入口候选方案、扫描验证和恶意样本处理边界。

### 0.4 V5.3 变更摘要

- 新增包名白名单机制：内置 Android 官方库与主流三方 SDK 前缀，支持 `*` 通配符、配置文件和 CLI 追加规则；命中白名单的 DEX 类/方法跳过风险、敏感、网络和代码能力检测。
- `init` 会生成 `data/config/package-whitelist.txt`，用户可以按行追加包名规则；扫描报告展示白名单规则数量和跳过统计。
- 项目工具集状态在 JSON/HTML 报告中使用相对路径展示，避免报告携带本机绝对路径。
- 文件清单所有目录均可点击展开；`assets/`、`lib/` 默认展开；每个目录层级最多渲染 999 项。
- 报告中涉及风险的表格按风险从高到低排序；权限信息、网络资产、SDK、组件、IOC、加密编码、明文可疑项均在 HTML 中直接展示完整检测项。
- 加解密编码线索按类型排序，新增“参考明文”列，对 Base64、Hex、JWT 做静态尝试解码，仅供人工复核。
- 明文字符串可疑项和高危项全部展示；全量字符串仍以 `attachments/strings.txt` 交付。
- HTML 报告支持暗黑/明亮主题切换，章节标题文本允许鼠标选择复制。
- 每次功能修改必须升级版本号、同步 `doc/` 文档与原型，并在验证通过后提交 Git。

---

## 1. 总体设计

### 1.1 一句话定位

`app-scan-cli` 是一个本地优先的安卓 App 侦察画像工具。它不是单纯的漏洞扫描器，也不是单纯的反编译工具，而是将 APK/AAB 的 Manifest、DEX、SO、资源、证书、域名、权限、组件、SDK、敏感信息、对抗能力、动态行为等信息组织成可复核的 App 技术画像，并可通过 Profile 生成专题分析报告。

### 1.2 核心理念

```text
输入 APK / AAB / APKS / XAPK / APKM
    ↓
输入校验与工作区准备
    ↓
基础解析：Manifest / DEX / SO / 资源 / 签名 / 字符串 / 文件树
    ↓
执行 Common Baseline 通用基线扫描（永远必扫）
    ↓
识别 App Type：游戏 / 金融 / 电商 / 社交 / 直播 / Hybrid / Flutter / RN / Xposed / 快应用等
    ↓
解析 Profile：用户指定 + 自动推荐 + 默认 app-recon
    ↓
构建扫描计划：通用基线 + AppType 追加 + Profile 专项 + 动态分析
    ↓
执行专项扫描器与规则包
    ↓
统一 Finding / Evidence / Section / IOC / Summary
    ↓
Profile 风险加权、专题摘要、原理链路归因
    ↓
输出 result.json + report.html
```

### 1.3 通用基线与 Profile 的关系

```text
最终扫描计划 = Common Baseline + AppType Enhancers + Profile Enhancers + Dynamic Enhancers + User Sections
```

关键原则：

- **Common Baseline 永远执行**：任何 Profile 都不能覆盖或删除通用扫描维度。
- **Profile 做增强，不做替代**：Profile 只能追加扫描器、加载规则包、提高某些 finding 的权重、改变报告排序、生成专题摘要。
- **App Type 与 Profile 解耦**：App Type 是样本事实，例如 `game`、`flutter`；Profile 是分析策略，例如 `cheat-analysis`、`privacy-compliance`。
- **同一个样本可以多 Profile**：例如一个游戏外挂样本可以同时启用 `app-recon`、`game-security`、`cheat-analysis`、`sdk-supply-chain`。
- **报告必须保留完整通用视图**：即使用户只关心外挂，也要能看到基础信息、签名、权限、组件、文件、SDK、网络、敏感信息等通用内容。

### 1.4 产品非目标

本工具不做以下事情：

- 不做漏洞利用、不生成 exploit、不绕过授权。
- 不承诺自动脱壳或还原所有加固样本。
- 不主动攻击第三方服务器。
- 不提供作弊、外挂使用、绕过检测的操作指导。
- 动态分析仅面向授权样本、测试设备、隔离环境。

---

## 2. 目录与报告结构要求

### 2.1 Markdown 开发文档目录要求

开发规范文档必须支持至少三级目录：

```text
1. 总体设计
  1.1 一句话定位
  1.2 核心理念
  1.3 通用基线与 Profile 的关系
2. 输入输出规范
  2.1 输入格式
  2.2 输出格式
3. 通用基线扫描体系
  3.1 基础身份画像
    3.1.1 包名与版本
    3.1.2 SDK 与 ABI
    3.1.3 图标与应用名
  3.2 签名与证书画像
  3.3 Manifest 安全画像
  ...
```

### 2.2 HTML 报告目录要求

HTML 原型必须提供左侧多级目录：

- 一级目录：总览、通用基线、Profile 专题、动态分析、Findings、IOC、建议。
- 二级目录：例如通用基线下的基础信息、签名、权限、组件、SDK、域名等。
- 三级目录：例如组件下的 Activity、Service、Receiver、Provider、Deep Link、Provider Authority。

目录交互要求：

- 左侧固定目录。
- 二级、三级目录缩进显示。
- 点击目录可定位到对应章节。
- 当前章节高亮可以作为 P1 功能。
- 移动端隐藏侧边栏，改为顶部目录或折叠目录。

---

## 3. 输入输出规范

### 3.1 支持输入类型

| 类型 | 后缀 | P0/P1 | 处理策略 |
|---|---|---:|---|
| APK | `.apk` | P0 | 直接 ZIP 解析，读取 Manifest、DEX、SO、资源、签名 |
| AAB | `.aab` | P1 | 使用 bundletool 或内置 ZIP 解析提取 base/module 信息 |
| APKS | `.apks` | P1 | 解包后分析 base-master.apk 与 split APK |
| XAPK | `.xapk` | P1 | 解包后分析 APK 与 OBB/资源包 |
| APKM | `.apkm` | P2 | 兼容 split APK 容器结构 |
| 目录 | folder | P1 | 批量扫描目录内 APK/AAB |
| URL | http/https | P2 | 下载到缓存后扫描，需显式开启 `--allow-download` |

### 3.2 输出文件结构

```text
reports/<scan_id>/
├── result.json                  # 主结果，包含 meta/target/summary/sections/findings/iocs/profiles
├── report.html                  # HTML 报告，附件链接均使用相对路径
├── attachments/
│   ├── file-manifest.json       # 机器可读完整目录和文件清单
│   └── strings.txt              # 全量 DEX/资源/Native 字符串
├── raw/
│   ├── manifest.xml             # 转换后的 AndroidManifest.xml
│   ├── files.json               # 文件清单
│   ├── strings.dex.json         # DEX 字符串池摘要
│   ├── so_symbols.json          # SO 符号摘要
│   ├── dynamic.logcat.txt       # 动态 logcat
│   ├── dynamic.net.json         # 动态网络连接
│   └── tool_status.json         # 外部工具状态
├── evidence/
│   ├── FIND-*.json              # 每个 finding 的结构化证据
│   └── snippets/                # 证据片段、Manifest 节点、字符串上下文
└── assets/
    └── app-icon.png             # 应用图标，如能提取；后缀按原始格式保留
```

### 3.3 JSON 顶层结构

```json
{
  "schema_version": "5.6.1",
  "meta": {},
  "target": {},
  "scan_plan": {},
  "profiles": [],
  "summary": {},
  "sections": {},
  "findings": [],
  "iocs": [],
  "evidence_index": [],
  "tool_status": [],
  "errors": [],
  "attachments": []
}
```

---

## 4. CLI 命令设计

### 4.1 全局命令

```bash
app-scan-cli [OPTIONS] COMMAND [ARGS]
```

全局参数：

| 参数 | 说明 |
|---|---|
| `--home PATH` | 数据目录，默认 `~/.app-scan-cli` |
| `--config PATH` | 配置文件路径 |
| `--verbose` / `-v` | 详细日志 |
| `--quiet` | 仅输出必要信息 |
| `--json` | 命令行输出 JSON |
| `--no-color` | 禁用彩色控制台输出 |
| `--version` | 输出版本 |

### 4.2 scan 命令

```bash
app-scan-cli scan <target> [OPTIONS]
```

核心参数：

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--profile TEXT` | `app-recon` | 可多次指定，如 `--profile cheat-analysis --profile game-security` |
| `--auto-profile / --no-auto-profile` | true | 是否根据样本自动推荐 Profile |
| `--sections TEXT` | all | 手动指定扫描维度，逗号分隔 |
| `--exclude-sections TEXT` | none | 排除某些维度，但不可排除 P0 基础解析 |
| `--dynamic` | false | 启用动态分析 |
| `--dynamic-depth basic|standard|deep` | basic | 动态分析深度 |
| `--output PATH` | `./reports/<scan_id>` | 输出目录 |
| `--html / --no-html` | true | 是否生成 HTML |
| `--json-report / --no-json-report` | true | 是否生成 JSON |
| `--force` | false | 覆盖已有报告 |
| `--timeout INT` | 600 | 单样本最大扫描秒数 |
| `--max-file-size MB` | 2048 | 最大输入文件大小 |
| `--evidence-level basic|full` | basic | 证据输出详细程度 |
| `--whitelist PATTERN` / `-w` | none | 追加包名白名单规则，支持 `*`，可多次指定 |
| `--whitelist-file PATH` | `data/config/package-whitelist.txt` | 指定包名白名单文件 |
| `--default-whitelist / --no-default-whitelist` | true | 是否启用内置 Android 官方库与主流 SDK 白名单 |

示例：

```bash
# 默认通用侦察画像
app-scan-cli scan sample.apk

# 游戏外挂专题分析，保留通用基线
app-scan-cli scan cheat.apk --profile cheat-analysis --profile game-security --dynamic --dynamic-depth deep

# 隐私合规预审
app-scan-cli scan app.apk --profile privacy-compliance

# 金融 App 重点画像
app-scan-cli scan bank.apk --profile finance-risk --dynamic

# 仅输出 JSON，适合 CI
app-scan-cli scan app.apk --profile sdk-supply-chain --json --no-html
```

### 4.3 profile 命令

```bash
app-scan-cli profile list
app-scan-cli profile show <profile_id>
app-scan-cli profile explain <target>
```

输出内容：

- Profile ID、名称、适用场景。
- 默认启用扫描器。
- 规则包。
- Finding 权重。
- 报告章节模板。
- 与其他 Profile 的兼容关系。

### 4.4 init / sync / doctor / report 命令

```bash
app-scan-cli init [--force] [--tools|--no-tools]
app-scan-cli sync [--type sdk|rules|profiles|tools|all] [--update-tools]
app-scan-cli doctor [--json]
app-scan-cli report render result.json --output report.html
app-scan-cli report list
app-scan-cli report diff old.json new.json
```

工具管理规则：

- `init` 默认下载工具；离线或 CI 环境可显式使用 `--no-tools`。
- 工具固定存放于项目根目录 `tools/`，不随 `--home` 改变。
- `tools/.tool-versions.json` 保存版本、来源、SHA-256、入口文件和安装时间。
- 更新采用临时目录下载、校验和安全解压，成功后原子替换旧版本。
- GitHub Release 工具按资产规则选择；`smali` 官方 GitHub 仓库没有 Release 二进制，因此从最新 Git tag 下载源码包并标记为需 Gradle 构建。
- 单个工具下载失败不破坏已安装版本，命令输出失败原因供重试。

白名单规则：

- `init` 会创建 `data/config/package-whitelist.txt`，每行一个 Java 包名前缀或通配符规则，例如 `com.vendor.sdk.*`。
- 内置白名单默认启用，覆盖 Android/Java/Kotlin 官方库和常见三方 SDK；使用 `--no-default-whitelist` 可关闭。
- CLI 的 `--whitelist` 会在本次扫描追加规则，优先用于临时过滤某个 SDK 包名。
- 白名单仅跳过有明确包名归属的 DEX 类/方法；DEX 全局字符串池无法可靠归属到类，只会跳过字符串本身就是白名单包名/类名的内容。
- SDK 识别本身不被白名单关闭，报告仍会展示 SDK 供应链画像。

---

## 5. 总体架构

### 5.1 源码目录

```text
src/app_scan_cli/
├── main.py
├── cli/
│   ├── scan.py
│   ├── profile.py
│   ├── init.py
│   ├── sync.py
│   ├── doctor.py
│   └── report.py
├── core/
│   ├── target_resolver.py
│   ├── workspace.py
│   ├── apk_parser.py
│   ├── bundle_parser.py
│   ├── manifest_parser.py
│   ├── dex_parser.py
│   ├── so_parser.py
│   ├── resource_parser.py
│   ├── signature_parser.py
│   ├── scan_context.py
│   └── orchestrator.py
├── scanners/
│   ├── base.py
│   ├── baseline/
│   ├── profile/
│   └── dynamic/
│       └── adb_dynamic.py
├── profiles/
│   ├── registry.py
│   ├── resolver.py
│   ├── plan_builder.py
│   ├── risk_weighter.py
│   ├── definitions/
│   │   ├── app_recon.yaml
│   │   ├── game_security.yaml
│   │   ├── cheat_analysis.yaml
│   │   ├── privacy_compliance.yaml
│   │   ├── finance_risk.yaml
│   │   ├── ecommerce_risk.yaml
│   │   ├── social_im.yaml
│   │   ├── live_streaming.yaml
│   │   ├── hybrid_webview.yaml
│   │   └── sdk_supply_chain.yaml
│   └── summaries/
├── sdk_rule_io.py
├── models/
│   ├── report.py
│   ├── finding.py
│   ├── evidence.py
│   ├── section.py
│   ├── profile.py
│   ├── ioc.py
│   └── common.py
├── db/
│   ├── migrations.py
│   ├── session.py
│   ├── repositories.py
│   └── seeds/
├── reports/
│   ├── json_generator.py
│   ├── html_renderer.py
│   └── templates/report.html.j2
├── integrations/
│   ├── aapt2.py
│   ├── apksigner.py
│   ├── apktool.py
│   ├── jadx.py
│   ├── bundletool.py
│   └── tool_runner.py
└── utils/
    ├── safe_zip.py
    ├── hashing.py
    ├── logging.py
    ├── json_util.py
    └── time.py
rules/
├── default_package_whitelist.json
├── official_sdk_prefixes.json
├── builtin_sdk_rules.json
├── packer_rules.json
├── cryptography_rules.json
├── code_security_rules.json
├── repackaging_rules.json
├── fraud_risk_rules.json
├── app_type_rules.json
└── app-scan-cli.db
```

### 5.2 扫描上下文模型

```python
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

@dataclass
class ScanContext:
    scan_id: str
    target_path: Path
    target_type: str
    workspace_dir: Path
    options: dict[str, Any]
    tool_status: dict[str, Any] = field(default_factory=dict)

    manifest: dict[str, Any] = field(default_factory=dict)
    manifest_xml: str | None = None
    files: list[dict[str, Any]] = field(default_factory=list)
    dex_files: list[dict[str, Any]] = field(default_factory=list)
    dex_classes: list[str] = field(default_factory=list)
    dex_methods: list[str] = field(default_factory=list)
    dex_strings: list[str] = field(default_factory=list)
    native_libs: list[dict[str, Any]] = field(default_factory=list)
    resources: list[dict[str, Any]] = field(default_factory=list)
    signature: dict[str, Any] = field(default_factory=dict)

    app_types: list[str] = field(default_factory=list)
    profiles: list[str] = field(default_factory=list)
    scan_plan: list[str] = field(default_factory=list)
```

---

## 6. 统一数据模型

### 6.1 Finding 模型

所有通用扫描器和 Profile 专项扫描器都必须输出统一 Finding。

```json
{
  "finding_id": "FIND-MANIFEST-EXPORTED-ACTIVITY-0001",
  "title": "发现可外部启动的导出 Activity",
  "description": "LoginActivity 设置 exported=true 且包含 intent-filter，可能扩大攻击面。",
  "severity": "medium",
  "confidence": 0.92,
  "category": "attack_surface",
  "profile_tags": ["app-recon", "privacy-compliance"],
  "rule_id": "manifest.exported.activity.with.intent_filter",
  "rule_version": "2026.06.24",
  "source": "static_manifest",
  "location": {
    "file": "AndroidManifest.xml",
    "path": "application/activity[@name='.ui.LoginActivity']",
    "component": ".ui.LoginActivity"
  },
  "evidence": ["EVID-0001"],
  "recommendation": "确认该 Activity 是否必须对外暴露；如非必要，设置 exported=false；如必须暴露，增加权限保护和参数校验。",
  "masvs": ["MASVS-PLATFORM"],
  "cwe": [],
  "tags": ["manifest", "activity", "exported", "attack-surface"]
}
```

### 6.2 Evidence 模型

```json
{
  "evidence_id": "EVID-0001",
  "type": "manifest_node",
  "source_file": "AndroidManifest.xml",
  "extractor": "ManifestSecurityScanner",
  "snippet": "<activity android:name=\".ui.LoginActivity\" android:exported=\"true\">",
  "offset": null,
  "line": 128,
  "matched_pattern": "android:exported=\"true\"",
  "redacted": false,
  "confidence": 0.95
}
```

### 6.3 Section 模型

```json
{
  "section_id": "permissions",
  "section_name": "权限信息",
  "level": 2,
  "parent_id": "baseline",
  "status": "done",
  "duration_ms": 238,
  "items_count": 42,
  "summary": "共发现 42 个权限，其中危险权限 9 个，特殊权限 3 个。",
  "data": {},
  "finding_refs": ["FIND-PERM-0001"]
}
```

### 6.4 IOC 模型

```json
{
  "ioc_id": "IOC-DOMAIN-0001",
  "type": "domain",
  "value": "script-update.example.com",
  "category": "script_update",
  "source": "dex_string",
  "first_seen_in": "classes3.dex",
  "profile_tags": ["cheat-analysis"],
  "confidence": 0.88
}
```

---

## 7. 通用基线扫描体系

通用基线是所有 Profile 的公共基础，必须默认执行。v5.6.1 延续身份、签名、Manifest、权限、组件、文件、DEX、Native、SDK、加固、异常结构、二次打包、网络、加解密、敏感信息、WebView、保护、App 类型、代码安全能力和涉诈/灰产风险画像等维度，并加强报告可复核性、白名单降噪能力、SDK 聚合降噪、动态分析和对反分析样本的识别。

### 7.1 基础身份画像 `basic_identity`

#### 7.1.1 应用基础信息

| 字段 | 说明 | 来源 |
|---|---|---|
| app_name | 应用名，支持从 resources.arsc 或 label 引用解析 | Manifest / resources |
| package_name | 包名 | Manifest |
| version_name | 版本名称 | Manifest |
| version_code | 版本号 | Manifest |
| min_sdk | 最低 SDK | Manifest |
| target_sdk | 目标 SDK | Manifest |
| compile_sdk | 编译 SDK，如可获得 | APK metadata / aapt2 |
| application_class | Application 类 | Manifest |
| launch_activity | 启动 Activity | Manifest intent-filter |
| app_icon | 报告内图标相对路径，例如 `assets/app-icon.png` | aapt2 badging / Manifest / res |
| app_icon_source | APK 内原始图标路径，例如 `res/mipmap-xxhdpi/ic_launcher.png` | aapt2 badging / Manifest / res |
| install_location | 安装位置 | Manifest |
| split_config | split APK 配置 | APKS/AAB |

图标提取要求：

- 优先读取 `aapt2 dump badging` 输出的 `application-icon-*` 与 `application: icon='...'`。
- Manifest / androguard 解析结果作为补充候选。
- 候选图像必须读取尺寸并过滤 1×1、2×2 或极小占位图，避免报告展示无意义透明图。
- 输出图标始终写入相对附件路径 `assets/app-icon.*`。

#### 7.1.2 文件身份信息

| 字段 | 说明 |
|---|---|
| file_name | 文件名 |
| file_size | 文件大小 |
| md5 / sha1 / sha256 | 文件哈希 |
| zip_comment | ZIP comment |
| build_time_guess | 基于 ZIP entry 时间推测构建时间，低信任 |
| entry_count | ZIP entry 数量 |
| compression_ratio | 压缩率，辅助发现 zip bomb 或异常资源 |

#### 7.1.3 运行环境画像

| 字段 | 说明 |
|---|---|
| abi_list | `arm64-v8a`、`armeabi-v7a`、`x86` 等 |
| dex_count | DEX 文件数量 |
| so_count | Native SO 数量 |
| resource_count | 资源文件数量 |
| asset_count | assets 文件数量 |
| has_kotlin | Kotlin metadata 线索 |
| has_flutter | Flutter 引擎线索 |
| has_react_native | RN bundle 线索 |
| has_unity | Unity 引擎线索 |

### 7.2 签名与证书画像 `signature_certificate`

#### 7.2.1 签名方案

必须检测：

- V1 JAR Signature。
- V2 APK Signature Scheme。
- V3 APK Signature Scheme。
- V3.1 APK Signature Scheme。
- V4 / idsig 文件线索。
- 是否签名完整有效。
- 是否存在多签名证书。
- 是否存在签名校验错误。
- apksigner 原始失败原因。

#### 7.2.2 证书信息

| 字段 | 说明 |
|---|---|
| subject | 证书主体 |
| issuer | 签发者 |
| serial_number | 序列号 |
| valid_from / valid_to | 有效期 |
| public_key_algorithm | RSA / EC 等 |
| public_key_sha256 | 公钥 SHA-256 |
| signature_algorithm | SHA256withRSA 等 |
| cert_fingerprint_md5/sha1/sha256 | 指纹 |
| is_debug_cert | 是否疑似 debug 证书 |
| cert_reuse_hint | 是否与已知样本证书复用 |

#### 7.2.3 关注项

- Debug 证书。
- 证书有效期异常。
- 仅 V1 签名。
- 签名不完整。
- 疑似重打包后证书变化。
- 多签名链异常。

### 7.3 Manifest 安全画像 `manifest_security`

#### 7.3.1 Application 属性

检测字段：

- `android:debuggable`
- `android:allowBackup`
- `android:fullBackupContent`
- `android:usesCleartextTraffic`
- `android:networkSecurityConfig`
- `android:requestLegacyExternalStorage`
- `android:extractNativeLibs`
- `android:allowClearUserData`
- `android:persistent`
- `android:testOnly`
- `android:largeHeap`
- `android:hardwareAccelerated`

#### 7.3.2 uses-sdk / uses-feature / queries

检测字段：

- minSdk / targetSdk / compileSdk。
- uses-feature 硬件依赖。
- Android 11+ package visibility `queries`。
- 可查询外部包名和 intent。

#### 7.3.3 自定义权限

检测：

- 自定义 permission 定义。
- protectionLevel。
- 组件是否使用权限保护。
- 自定义权限是否过宽。

### 7.4 权限画像 `permissions`

#### 7.4.1 权限分类

| 分类 | 示例 |
|---|---|
| 普通权限 | INTERNET、ACCESS_NETWORK_STATE |
| 危险权限 | CAMERA、RECORD_AUDIO、READ_CONTACTS、ACCESS_FINE_LOCATION |
| 特殊权限 | SYSTEM_ALERT_WINDOW、REQUEST_INSTALL_PACKAGES、MANAGE_EXTERNAL_STORAGE |
| 高敏权限 | BIND_ACCESSIBILITY_SERVICE、DEVICE_ADMIN、PACKAGE_USAGE_STATS |
| 厂商权限 | com.miui / huawei / vivo / oppo 等 |
| 自定义权限 | App 自定义 permission |

#### 7.4.2 输出内容

每个权限输出：

- 权限名。
- protection level。
- 权限说明。
- 是否危险权限。
- 是否 Profile 重点权限。
- 来源 Manifest 节点。
- 可能用途推测。

#### 7.4.3 Profile 权限加权示例

| 权限 | app-recon | cheat-analysis | privacy-compliance | finance-risk |
|---|---:|---:|---:|---:|
| SYSTEM_ALERT_WINDOW | Medium | High | Medium | Medium |
| BIND_ACCESSIBILITY_SERVICE | High | Critical | High | High |
| REQUEST_INSTALL_PACKAGES | Medium | High | Medium | High |
| READ_SMS | High | Medium | Critical | Critical |
| QUERY_ALL_PACKAGES | Medium | High | High | High |

### 7.5 四大组件与暴露面 `components_attack_surface`

#### 7.5.1 Activity

输出字段：

- name。
- exported。
- permission。
- intent-filter。
- scheme/host/path。
- taskAffinity。
- launchMode。
- theme。
- 是否启动 Activity。
- 是否 Deep Link 入口。
- 风险说明。

#### 7.5.2 Service

检测：

- exported Service。
- Foreground Service。
- AccessibilityService。
- VPN Service。
- JobService。
- Push Service。
- 远程进程 Service。

#### 7.5.3 Receiver

检测：

- exported Receiver。
- BOOT_COMPLETED。
- SMS_RECEIVED。
- PACKAGE_ADDED / REMOVED。
- CONNECTIVITY_CHANGE。
- 自定义广播。

#### 7.5.4 Provider

检测：

- exported Provider。
- authorities。
- grantUriPermissions。
- readPermission / writePermission。
- pathPermission。
- FileProvider 暴露路径。

#### 7.5.5 Deep Link / App Link

检测：

- scheme。
- host。
- path / pathPrefix / pathPattern。
- autoVerify。
- http/https App Link。
- 自定义 scheme 冲突风险。
- 未校验参数入口。

### 7.6 文件与资源画像 `file_resource_inventory`

#### 7.6.1 文件树

输出：

- 顶层目录统计。
- DEX 文件列表。
- SO 文件列表。
- assets 文件列表。
- res 文件列表。
- META-INF 文件。
- unknown/异常后缀文件。

#### 7.6.2 文件类型统计

| 类型 | 示例 |
|---|---|
| DEX | classes.dex, classes2.dex |
| Native | Native 字符串池 |
| 配置 | json, xml, properties, ini, txt |
| 脚本 | lua, js, mrpa, atc, py |
| 证书 | cer, pem, crt, bks, jks, p12 |
| 模型 | tflite, onnx, mlmodel |
| 数据库 | db, sqlite |
| 资源包 | obb, pak, assetbundle |

#### 7.6.3 异常文件关注项

- 可执行文件放入 assets。
- 注入器二进制。
- 脚本包。
- 私钥/证书。
- 未知高熵文件。
- 大型加密资源包。

### 7.7 DEX 与代码画像 `dex_code_inventory`

#### 7.7.1 类、包、方法统计

- DEX 数量。
- 类数量。
- 方法数量。
- 字符串数量。
- 包名前缀 TopN。
- 混淆程度评分。
- 反射调用线索。
- 动态加载线索。

#### 7.7.2 代码特征

检测：

- `DexClassLoader` / `PathClassLoader`。
- `System.loadLibrary` / `System.load`。
- `Runtime.exec`。
- `ProcessBuilder`。
- `Class.forName`。
- `java.lang.reflect`。
- WebView JSBridge。
- 加密 API。
- 网络 API。
- 文件读写 API。
- 安装 APK API。

### 7.8 Native SO 画像 `native_inventory`

#### 7.8.1 SO 基础信息

- so 名称。
- ABI。
- 文件大小。
- hash。
- ELF header。
- 是否 stripped。
- 是否包含符号表。
- 导入函数。
- 导出函数。
- 依赖库。
- 可疑字符串。

#### 7.8.2 Native 风险线索

检测：

- `ptrace`。
- `dlopen` / `dlsym`。
- `mprotect`。
- `memfd_create`。
- `/proc/self/maps`。
- `/proc/self/status`。
- `gettimeofday` / `clock_gettime`。
- socket / connect。
- anti-debug / anti-emulator 字符串。

### 7.9 三方 SDK 与供应链画像 `third_party_sdk`

#### 7.9.1 SDK 识别来源

- LibChecker-Rules。
- 自建 SDK 规则。
- 本地单页 HTML 规则编辑器导出的 JSON。
- 包名前缀规则。
- Native SO 规则。
- Manifest 组件规则。
- assets/config 规则。

#### 7.9.2 SDK 输出字段

| 字段 | 说明 |
|---|---|
| sdk_name | SDK 名称 |
| vendor | 厂商 |
| category | 支付、广告、统计、推送、地图、IM、直播、安全、脚本、外挂等 |
| version | 尽可能提取版本 |
| match_type | NATIVE / DEX / ACTIVITY / SERVICE / RECEIVER / PROVIDER / STATIC |
| evidence | 匹配证据 |
| privacy_related | 是否隐私相关 |
| profile_relevance | 与当前 Profile 的相关性 |

#### 7.9.3 内置 SDK 规则维护要求

- 内置规则只覆盖高频、稳定、低误报特征；优先使用完整包名前缀、明确 SO 文件名、明确类名或明确字符串。
- 数据库规则与内置规则合并执行；数据库规则用于项目本地扩展，不能依赖白名单关闭 SDK 识别。
- SignatureKiller、Hook 框架、广告/推送/统计/支付/地图/跨端框架等类别必须保留清晰 category，报告按 SDK 名称、类别、匹配类型和证据展示。
- DEX 类证据必须按 SDK 稳定包名前缀归并，例如 `com.alipay.sdk.*`；`R.anim`、`R.attr`、`R.bool` 等资源子类不得展开成大量重复证据。
- Android/Jetpack/Kotlin/Material 等官方开发库不进入三方 SDK / 供应链画像。
- SDK 规则编辑器必须保持单页、本地、无网络依赖；扫描流程只读取数据库规则，不直接耦合 HTML 编辑器。

#### 7.9.4 SDK 规则编辑器命令

```bash
python -m app_scan_cli.main sdk-rules editor --output tools/sdk-rule-editor.html
python -m app_scan_cli.main sdk-rules export sdk-rules.json
python -m app_scan_cli.main sdk-rules import sdk-rules.json --clear
```

### 7.10 异常结构 / 反侦察洞察 `anti_analysis_insights`

#### 7.10.1 检测目标

该维度用于识别恶意或灰色 APK 常见的 ZIP 结构伪装、乱码文件名、重复条目、文件/目录冲突和签名/清单结构异常。它与普通文件清单分离展示，避免重要反分析线索被“文件数量异常”一条摘要吞掉。

#### 7.10.2 重点特征

- 大量乱码、控制字符、异常非拉丁字符或高熵文件名。
- 同一路径既作为文件又作为目录前缀，例如 `classes.dex` 与 `classes.dex/...`。
- ZIP central directory 出现重复路径条目。
- ZIP 条目标记加密位或疑似伪加密结构。
- `AndroidManifest.xml` 重复或解析异常。
- apksigner 报告 `Missing META-INF/MANIFEST.MF` 等签名/清单完整性错误。

#### 7.10.3 输出字段

| 字段 | 说明 |
|---|---|
| risk_level | critical / high / medium / low / info |
| score | 0-100 结构风险分 |
| anomaly_count | 异常类型数量 |
| garbled_filename_count | 乱码/噪声文件名数量 |
| duplicate_entry_count | 重复 ZIP 条目数量 |
| file_directory_shadow_count | 文件/目录同名冲突数量 |
| encrypted_entry_count | ZIP 加密标志条目数量 |
| items | 全部异常项，按风险排序，包含样例 |

### 7.11 二次打包 / 签名绕过检测 `repackaging`

#### 7.11.1 检测目标

该维度用于识别“被重新签名、注入壳代码、携带签名绕过逻辑、内嵌原始 APK 或签名 Hook 框架”的静态线索。它不是恶意定性结论，但应在报告中单独展示，避免被普通 SDK 或加固检测吞掉。

#### 7.11.2 重点特征

- `libSignatureKiller.so`、`SignatureKiller`、`ApkSignatureKillerEx`。
- `https://github.com/L-JINBIN/ApkSignatureKillerEx`、`https://github.com/L-JINBIN/ApkSignatureKiller`。
- `PmsHookApplication`、`cc.binmt.signature` 等 MT 去签 / PackageManager Hook 相关包名和类名。
- `origin.apk`、`original.apk` 或 `assets/` 下内嵌 APK。
- `PackageManager.getPackageInfo` 与 `signatures` / `signingInfo` / `GET_SIGNATURES` / `GET_SIGNING_CERTIFICATES` 的组合。
- Application 类被替换为 `StubApp`、`ProxyApplication`、`ShellApplication`、`PmsHookApplication` 等包装入口时，应作为可疑线索。

#### 7.11.3 输出字段

| 字段 | 说明 |
|---|---|
| risk_level | critical / high / medium / low / info |
| score | 0-100 静态风险分 |
| indicator_count | 命中特征数量 |
| indicators | 全部命中特征，按风险从高到低排序 |
| summary | 按严重等级汇总 |

### 7.11 网络画像 `network_profile`

#### 7.11.1 静态网络资产

检测：

- 域名。
- IP。
- URL。
- WebSocket。
- CDN。
- OSS / S3 / COS / OBS。
- 内网地址。
- localhost / 本地代理。
- Debug / test / staging / dev 环境。
- HTTP 明文 URL。
- 证书 Pinning 线索。

#### 7.11.2 network security config

解析：

- 是否允许 cleartext。
- domain-config。
- trust-anchors。
- debug-overrides。
- pin-set。
- certificateTransparency。

### 7.12 加解密算法画像 `cryptography`

输入语料：

- DEX 字符串、类名和方法名。
- `assets/`、`res/` 等资源中的 XML、JSON、JavaScript、HTML、配置和脚本文本。
- Native SO 中受限数量的可打印字符串。

识别内容：

- AES、DES/3DES、RSA、ECC、ChaCha20/Poly1305、Blowfish、RC4、SM2/SM3/SM4。
- HMAC、PBKDF2、HKDF、scrypt、Argon2、MD5、SHA-1、SHA-2。
- Android Keystore、`KeyGenParameterSpec`、`KeyProperties`。
- `AES/GCM/NoPadding`、`AES/ECB/PKCS5Padding`、`RSA/ECB/PKCS1Padding` 等 transformation。
- Base64、Hex、JWT 等编码/封装线索，并输出长度、来源、原始值、可打印率和熵等指标。

重点 Finding：

- AES 未指定模式导致默认 ECB。
- AES/DES/3DES ECB。
- DES/3DES、RC4 等传统算法。
- RSA NoPadding / PKCS#1 v1.5 而非 OAEP。
- MD5、SHA-1 用于安全完整性场景的线索。
- 疑似硬编码密钥、IV 或盐值。

边界：

- 仅做静态识别和风险提示，不执行 APK 内代码。
- 不暴力破解未知密钥，不将识别到的密文或密钥上传外部服务。
- 单一字符串命中不等于已证实漏洞，报告必须提供置信度和人工复核说明。

### 7.13 敏感信息画像 `secrets_plaintext`

#### 7.13.1 检测类型

- API Key。
- AK/SK。
- Token。
- OAuth Client ID / Secret。
- 私钥。
- 证书密码。
- 数据库连接串。
- Base64 编码信息。
- JWT。
- 云服务 Endpoint。
- 调试开关。
- 测试账号。

#### 7.13.2 原始值与附件策略

- 扫描结果、Finding、Evidence、JSON、HTML 和附件必须保留原始值，不允许掩码、替换或脱敏。
- HTML 的“全部可疑”和“高危泄露”页签必须展示全部检测项，并按风险从高到低排序；“命中内容”与“原始内容”没有额外语义时不得重复展示。
- 不再使用 `attachments/sensitive-findings.json` 承载可疑项；可疑项直接写入 JSON 和 HTML。
- `attachments/strings.txt` 保存 DEX、资源和 Native 的全量字符串，并由 HTML 使用相对路径链接。
- 除全量字符串等体量极大的原始集合外，各章节检测结果项应直接展示在 HTML 中，不再要求用户跳转附件查看。

### 7.14 WebView 与 Hybrid 画像 `webview_hybrid`

检测：

- WebView 组件。
- `addJavascriptInterface`。
- JavaScript enabled。
- file access。
- mixed content mode。
- WebChromeClient / WebViewClient。
- URL load 来源。
- JSBridge 方法名。
- Cordova / Capacitor / H5 容器。

### 7.15 加固、混淆与反分析画像 `protection_anti_analysis`

检测：

- 加壳/加固厂商。
- DEX 加密。
- SO 加密。
- 资源加密。
- 字符串加密。
- 控制流混淆。
- 反调试。
- 反模拟器。
- Root 检测。
- Hook 检测。
- Frida 检测。
- Xposed 检测。

### 7.16 App 类型识别 `app_type_detection`

支持多类型叠加：

| 类型 | 标识 | 检测依据 |
|---|---|---|
| 通用 | generic | 默认 |
| 游戏 | game | Unity/Cocos/Unreal/libgame.so/资源包 |
| 金融 | finance | 银行/支付/加密/安全 SDK |
| 电商 | ecommerce | 支付/订单/购物车/商城 SDK |
| 社交 IM | social_im | IM SDK/WebSocket/推送 |
| 视频直播 | live_streaming | 播放器/推流/RTC/CDN |
| 工具 | utility | 系统权限/设备管理/文件管理 |
| Hybrid | hybrid | WebView/JSBridge/H5 容器 |
| Flutter | flutter | libflutter.so / Dart assets |
| React Native | react_native | RN bundle / libreactnativejni |
| Xposed 模块 | xposed | assets/xposed_init / Xposed API |
| 快应用 | quickapp | hapjs / 快应用容器 |
| 疑似外挂 | cheat_tool | Hook/注入/脚本/悬浮窗/加速器特征 |

### 7.17 代码安全能力与风险线索 `code_security`

通用规则至少覆盖：

- 动态 DEX/内存代码加载。
- `Runtime.exec`、`ProcessBuilder`、shell 与 root 命令执行。
- TrustAll、任意 HostnameVerifier、`SslErrorHandler.proceed` 等 TLS 绕过线索。
- WebView 文件 URL 通用访问与调试能力。
- ptrace、Frida Gadget、Substrate、Dobby 等 Native Hook/注入线索。
- IMEI、OAID、Advertising ID 等设备标识采集 API。
- 剪贴板读取 API。

规则命中必须输出来源、匹配片段、严重等级、置信度、CWE（如适用）和修复建议。该维度描述“能力与风险线索”，不得把单一静态命中直接描述为已证实漏洞。

### 7.18 涉诈 / 灰产风险画像 `fraud_risk`

该维度用于对恶意或灰色样本做研判线索聚合，不替代人工取证或法律定性。

检测方法论：

- 金融、证券、投资、交易、充值、提现、虚拟币等业务语义。
- 展示名称、随机化包名、内部业务类名之间的错配。
- 摄像头、相册、存储、定位、设备标识等敏感资料采集能力。
- WebView / 远程页面 / JSBridge 等动态落地页承载能力。
- 乱码文件名、重复条目、签名异常等反分析结构。

输出字段：

| 字段 | 说明 |
|---|---|
| risk_level | critical / high / medium / low / info |
| score | 0-100 风险画像分 |
| indicator_count | 命中维度数量 |
| indicators | 画像指标，包含等级、类别、置信度、证据和说明 |
| methodology | 当前研判方法说明 |

---

## 8. Profile 机制

### 8.1 Profile 定义结构

```yaml
profile_id: cheat-analysis
name: 外挂 / 修改器 / 破解包分析
version: 5.6.1
description: 面向游戏外挂、破解包、辅助工具、脚本自动化样本的专题分析 Profile。
base_required: true
app_type_hints:
  - game
  - cheat_tool
include_scanners:
  - cheat_type
  - cheat_overview
  - native_hook
  - process_injection
  - speed_hack
  - script_automation
  - overlay_control
  - auto_input
  - evasion
  - dynamic_maps
  - dynamic_strace
  - cheat_ioc
rule_packs:
  - rules/cheat/native_hook.yaml
  - rules/cheat/script_automation.yaml
  - rules/cheat/evasion.yaml
weights:
  permissions.SYSTEM_ALERT_WINDOW: +2
  permissions.BIND_ACCESSIBILITY_SERVICE: +3
  native.ptrace: +3
  native.gettimeofday_hook: +3
report_sections:
  - cheat_summary
  - cheat_principle_chain
  - cheat_static_features
  - cheat_dynamic_features
  - cheat_detection_rules
  - defense_advice
```

### 8.2 Profile 解析策略

Profile 来源优先级：

1. 用户显式指定 `--profile`。
2. 配置文件默认 profile。
3. 自动推荐 profile。
4. 默认 `app-recon`。

Profile 合并规则：

- 扫描器列表去重。
- 规则包合并。
- 权重叠加。
- 报告章节按优先级排序。
- 相同 finding 不重复输出，只追加 profile_tags。

### 8.3 自动推荐 Profile

Profile 推荐器根据以下证据计算置信度：

| 证据 | 示例 |
|---|---|
| App Type | game、finance、hybrid |
| 权限 | SYSTEM_ALERT_WINDOW、Accessibility |
| SDK | 支付 SDK、广告 SDK、直播 SDK、游戏引擎 |
| Native 特征 | ptrace、Substrate、Frida、Unity |
| 资源文件 | lua、mrpa、assetbundle、obb |
| 域名 | script update、payment、ad tracking |
| Manifest | WebView、Deep Link、exported components |

输出：

```json
{
  "recommended_profiles": [
    {"profile_id": "cheat-analysis", "confidence": 0.86, "reason": ["发现 ptrace", "发现脚本配置", "发现悬浮窗权限"]},
    {"profile_id": "game-security", "confidence": 0.73, "reason": ["发现 Unity 引擎", "发现游戏资源包"]}
  ]
}
```

---

## 9. 内置 Profile 清单

### 9.1 `app-recon`：通用 App 侦察画像

默认 Profile。侧重完整信息搜集与画像。

重点章节：

- 基础身份画像。
- 签名证书画像。
- Manifest 安全画像。
- 权限与组件。
- SDK 识别。
- 域名/IP/URL。
- 敏感信息。
- 加固/反分析。
- App 类型识别。

适合：所有 APK 默认分析、竞品画像、样本初筛。

### 9.2 `privacy-compliance`：隐私合规预审

侧重隐私相关权限、SDK、数据采集、隐私政策链接、跨境或第三方域名线索。

增强维度：

- 隐私敏感权限。
- 定位/通讯录/短信/相册/麦克风/摄像头。
- 广告 SDK。
- 统计 SDK。
- 推送 SDK。
- 设备指纹 API。
- 剪贴板、传感器、安装列表。
- 隐私政策 URL。
- 第三方域名归类。

Profile 特别 Finding：

- 高敏权限组合。
- 隐私 SDK 过多。
- 未发现隐私政策 URL。
- 发现设备标识采集 API。
- HTTP 明文上报隐私数据线索。

### 9.3 `finance-risk`：金融 App 风险画像

侧重支付、证书、Root/Hook/调试检测、安全键盘、加密与网络安全。

增强维度：

- SSL Pinning。
- Root 检测。
- Hook 检测。
- Frida/Xposed 检测。
- 加密算法。
- 安全键盘。
- WebView 支付入口。
- Deep Link 支付跳转。
- 证书与签名强度。
- 明文传输与调试环境。

### 9.4 `ecommerce-risk`：电商与支付场景画像

侧重支付 SDK、订单链路、WebView、Deep Link、活动页、分享、推送、埋点、客服 IM。

增强维度：

- 支付 SDK 识别。
- 微信/支付宝/银联/PayPal 等。
- WebView JSBridge。
- Deep Link 跳转。
- 活动页 URL。
- 推送通道。
- 订单/优惠券/营销相关域名。
- 客服 IM SDK。

### 9.5 `game-security`：游戏安全画像

侧重游戏引擎、资源包、热更新、Native 逻辑、反调试、模拟器、外挂攻击面。

增强维度：

- Unity / Cocos / Unreal 识别。
- Lua/IL2CPP/Mono。
- AssetBundle / OBB / pak。
- 游戏脚本与热更新。
- Native SO 重点分析。
- 反调试/反模拟器/Root/Hook。
- 游戏服务器域名。
- GM/debug/test 环境线索。

### 9.6 `cheat-analysis`：外挂、修改器、破解包分析

侧重外挂类型识别、Hook、注入、加速、脚本自动化、悬浮窗、自动点击、动态行为、IOC。

#### 9.6.1 外挂类型识别

分类：

| 类型 | 检测线索 |
|---|---|
| 破解包 | 证书异常、包名伪装、资源替换、签名变化、Manifest 异常 |
| 修改器 | 悬浮窗、内存修改、Native Hook、加速函数 Hook |
| 脚本辅助 | Lua/MRPA/ATC/JS 脚本、脚本云更新、Runner 类 |
| 注入器 | ptrace、elfinject、Inject 二进制、dlopen/dlsym |
| 自动点击 | AccessibilityService、Instrumentation、input tap/swipe |
| 多开/虚拟化 | 虚拟容器、插件加载、包名映射 |
| C2/配置下发 | 脚本更新 URL、远程配置、OSS/CDN |

#### 9.6.2 外挂原理链路

报告需要自动组织链路：

```text
悬浮窗控制台
  → 用户选择目标游戏进程
  → 注入器 ptrace attach
  → dlopen 加载 Hook SO
  → Hook 时间/输入/游戏逻辑函数
  → 云脚本更新任务
  → 自动点击或内存修改执行
```

#### 9.6.3 专项扫描器

| 扫描器 | 作用 |
|---|---|
| `cheat_type` | 外挂类型识别 |
| `native_hook` | Substrate/Xposed/Frida/Inline Hook |
| `process_injection` | ptrace/Inject/elfinject/proc maps |
| `speed_hack` | gettimeofday/clock_gettime/nanosleep/time hook |
| `script_automation` | Lua/MRPA/ATC/JS 脚本与云更新 |
| `overlay_control` | 悬浮窗、FloatWindow、控制面板 |
| `auto_input` | 无障碍、Instrumentation、模拟点击 |
| `evasion` | 反调试、反模拟器、隐藏、延迟加载 |
| `cheat_ioc` | 输出包名、证书、SO、域名、URL、类名、脚本路径 |
| `defense_advice` | 面向游戏安全团队输出检测与防护建议 |

### 9.7 `social-im`：社交/IM 画像

重点：IM SDK、WebSocket、推送、音视频、联系人、相册、位置、分享、二维码、群聊。

### 9.8 `live-streaming`：视频/直播画像

重点：RTC、推流、播放器、CDN、编解码 SO、直播间 IM、礼物支付、录屏权限。

### 9.9 `hybrid-webview`：Hybrid/H5 容器画像

重点：WebView、JSBridge、file access、mixed content、Deep Link、远程 H5 域名、离线包。

### 9.10 `sdk-supply-chain`：SDK 供应链画像

重点：SDK 清单、版本识别、隐私 SDK、广告 SDK、过期 SDK、自研 SDK、Native 依赖、SBOM。

### 9.11 `malware-triage`：恶意样本初筛

重点：动态加载、命令执行、短信/通讯录/安装包、持久化、反分析、C2、敏感权限组合。仅输出防御分析，不提供攻击操作。

---

## 10. Profile 专项扫描器详细规格

### 10.1 `cheat_type` 外挂类型识别

输入：通用基线输出的权限、组件、SO、DEX 类、字符串、文件树、域名。

输出：

```json
{
  "cheat_types": [
    {"type": "modifier", "confidence": 0.91, "evidence": ["SYSTEM_ALERT_WINDOW", "libspeed.so", "gettimeofday"]},
    {"type": "script_automation", "confidence": 0.86, "evidence": ["assets/scripts/main.lua", "ScriptRunner"]}
  ],
  "primary_type": "破解包 + 修改器 + 脚本辅助",
  "summary": "样本具备悬浮窗控制、Native Hook、脚本热更新和自动输入能力。"
}
```

### 10.2 `native_hook` Native Hook 分析

检测目标：

- `libsubstrate.so`
- `MSHookFunction`
- `MSHookMessageEx`
- `xhook`
- `DobbyHook`
- `frida-gadget`
- `inlineHook`
- `dlopen` / `dlsym`
- `mprotect`
- PLT/GOT Hook 字符串

输出：Hook 框架、Hook 函数、目标库、证据 SO、置信度。

### 10.3 `process_injection` 进程注入分析

检测目标：

- `ptrace`
- `PTRACE_ATTACH`
- `Inject`
- `elfinject`
- `/proc/%d/maps`
- `/proc/%d/mem`
- `run-as`
- `su -c`
- `am start`
- `app_process`

输出：注入器文件、注入 API、目标进程选择逻辑、动态 maps 证据。

### 10.4 `speed_hack` 加速与时间篡改分析

检测目标：

- `gettimeofday`
- `clock_gettime`
- `time`
- `nanosleep`
- `usleep`
- `SystemClock.elapsedRealtime`
- `Choreographer`
- `Time.deltaTime`
- Unity/Cocos 时间 API。

输出：时间函数 Hook 线索、加速倍率配置、UI 控制字段、动态调用频率。

### 10.5 `script_automation` 脚本自动化分析

检测目标：

- `.lua`、`.mrpa`、`.atc`、`.js`、`.py`。
- `ScriptRunner`。
- `LuaEngine`。
- `Auto.js`。
- 按键精灵、触动精灵、MQM、MRPA。
- 脚本云更新 URL。
- 脚本版本配置。

输出：脚本文件、脚本引擎、脚本更新地址、任务名称、自动化能力。

### 10.6 `overlay_control` 悬浮窗操控分析

检测：

- `SYSTEM_ALERT_WINDOW`。
- `TYPE_APPLICATION_OVERLAY`。
- `WindowManager.addView`。
- FloatWindow 类。
- 悬浮控制面板布局。
- 开关、倍率、脚本选择 UI。

### 10.7 `auto_input` 自动点击与输入模拟分析

检测：

- AccessibilityService。
- `dispatchGesture`。
- `Instrumentation.sendPointerSync`。
- `input tap` / `input swipe`。
- `MotionEvent.obtain`。
- Root shell 输入。

### 10.8 `evasion` 躲避手段分析

检测：

- 反调试：TracerPid、ptrace self、Debug.isDebuggerConnected。
- 反模拟器：qemu、goldfish、ranchu、genymotion、build.prop。
- 反 Root：su、Magisk、busybox。
- 反 Hook：Frida/Xposed/Substrate 检测。
- 动态加载：DexClassLoader、dlopen 下载 SO。
- 字符串加密、高熵配置。
- 延迟执行、远程配置开关。

---

## 11. 动态分析规格

### 11.1 动态分析模式

| 模式 | 采集内容 | 要求 |
|---|---|---|
| basic | 安装、启动、进程、logcat 摘要 | adb |
| standard | basic + 网络连接 + 文件变化 + dumpsys | adb |
| deep | standard + run-as 文件快照；后续扩展 maps / strace / Frida | adb + 可选 root/调试环境 |

### 11.2 动态采集器

| 采集器 | 输出 |
|---|---|
| `running_app` | 包名、PID、进程、Activity 栈 |
| `logcat` | 关键日志、异常、URL、SDK 初始化 |
| `network` | 连接域名/IP/端口、DNS、HTTP 明文线索 |
| `filesystem` | run-as 可访问文件、缓存、脚本下载、动态 dex/so；失败时保留原始错误 |
| `maps` | 已加载 SO、匿名映射、frida/substrate 线索；后续 deep 能力 |
| `strace` | ptrace、openat、connect、mprotect、dlopen 等 syscall；后续 deep 能力 |
| `dumpsys` | 权限、服务、窗口、无障碍、通知、网络 |

### 11.3 安全边界

- 仅在用户授权设备上运行。
- 默认不 root。
- root/strace/frida 必须显式开启。
- 不执行越权操作。
- 不上传样本和动态日志，除非用户显式配置远程平台。

---

## 12. 规则库设计

### 12.0 根目录规则文件约束

v5.6.1 当前实现采用“根目录平铺规则 JSON + 随仓库分发的 SQLite 规则库”的组合：

- 根目录 `rules/` 只允许放规则/特征库 JSON/DB 文件，不放 Python 代码、缓存、工具、报告、真实样本或子目录。
- 扫描器通过 `app_scan_cli/core/rule_assets.py` 加载 `rules/*.json` 和 `rules/app-scan-cli.db`，不得在扫描器中继续堆放大块内置规则常量。
- 当前根目录规则资产包括默认包名白名单、官方 SDK 前缀、内置 SDK、加固、加解密、代码安全、二次打包、涉诈画像、AppType 和默认 SDK 规则数据库。
- SDK 规则编辑器导出的用户规则通过 `sdk-rules import` 导入默认数据库；根目录内置 JSON 规则和数据库扩展规则合并执行，并随仓库提交。
- 规则改动必须同步更新 `doc/维护文档.md`、`doc/使用说明.md` 或本 SPEC 中对应说明，并补充至少一次扫描或单元测试验证。

### 12.1 规则表总览

| 表 | 作用 |
|---|---|
| `rules` | 统一规则主表 |
| `rule_patterns` | 规则匹配模式 |
| `rule_packs` | 规则包 |
| `sdk_rules` | SDK 识别 |
| `app_type_rules` | App Type 识别 |
| `profile_rules` | Profile 推荐规则 |
| `secret_rules` | 敏感信息规则 |
| `domain_rules` | 域名分类规则 |
| `native_rules` | Native/SO 规则 |
| `manifest_rules` | Manifest 风险规则 |
| `component_rules` | 组件暴露面规则 |
| `cheat_rules` | 外挂专项规则 |
| `ignore_rules` | 误报忽略规则 |

### 12.2 统一规则 Schema

```sql
CREATE TABLE rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    confidence REAL NOT NULL DEFAULT 0.8,
    description TEXT,
    recommendation TEXT,
    source TEXT,
    source_url TEXT,
    version TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE rule_patterns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    target TEXT NOT NULL,
    match_type TEXT NOT NULL,
    pattern TEXT NOT NULL,
    is_regex INTEGER NOT NULL DEFAULT 0,
    weight REAL NOT NULL DEFAULT 1.0,
    FOREIGN KEY(rule_id) REFERENCES rules(rule_id)
);
```

### 12.3 规则匹配目标

- file_path。
- file_name。
- manifest_xml。
- manifest_node。
- dex_class。
- dex_method。
- dex_string。
- so_name。
- so_symbol。
- so_string。
- resource_name。
- url。
- domain。
- permission。
- component。
- dynamic_log。
- dynamic_maps。
- dynamic_syscall。

---

## 13. 数据库设计

### 13.1 数据库文件

```text
rules/app-scan-cli.db
```

### 13.2 扫描任务表

```sql
CREATE TABLE scan_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL UNIQUE,
    target TEXT NOT NULL,
    target_type TEXT,
    file_hash_sha256 TEXT,
    file_size INTEGER,
    profiles_json TEXT,
    app_types_json TEXT,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    options_json TEXT,
    summary_json TEXT,
    error TEXT
);
```

### 13.3 扫描章节表

```sql
CREATE TABLE scan_sections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    section_id TEXT NOT NULL,
    parent_id TEXT,
    level INTEGER DEFAULT 1,
    section_name TEXT NOT NULL,
    status TEXT NOT NULL,
    result_path TEXT,
    item_count INTEGER DEFAULT 0,
    finding_count INTEGER DEFAULT 0,
    duration_ms INTEGER,
    started_at TEXT NOT NULL,
    finished_at TEXT
);
```

### 13.4 Findings 表

```sql
CREATE TABLE scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    rule_id TEXT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL,
    category TEXT,
    profile_tags_json TEXT,
    location_json TEXT,
    evidence_json TEXT,
    recommendation TEXT,
    created_at TEXT NOT NULL
);
```

---

## 14. 报告设计

### 14.1 HTML 报告总体结构

```text
报告 Header
  - 工具版本、报告类型、Profile 标签
  - App 图标、包名、应用名、版本、文件大小、哈希、扫描时间、耗时

摘要条 Summary Bar
  - 扫描维度数
  - 通用基线维度数
  - Profile 追加维度数
  - Critical/High/Medium/Low
  - SDK 数
  - 域名/IP 数
  - 证据数

左侧多级目录
  1. 扫描总览
    1.1 目标信息
    1.2 Profile 策略
    1.3 风险摘要
  2. 通用基线画像
    2.1 基本信息
    2.2 签名信息
    2.3 Manifest 安全
    2.4 权限信息
    2.5 四大组件
      2.5.1 Activity
      2.5.2 Service
      2.5.3 Receiver
      2.5.4 Provider
      2.5.5 Deep Link
    2.6 文件清单
    2.7 三方 SDK
    2.8 加固检测
    2.9 异常结构 / 反侦察洞察
    2.10 二次打包 / 签名绕过检测
    2.11 域名与 IP
    2.12 加解密算法
    2.13 明文字符串
    2.14 WebView
    2.15 App 类型识别
    2.16 代码安全能力
    2.17 涉诈 / 灰产风险洞察
  3. Profile 专题分析
    3.1 外挂分析
    3.2 游戏安全
    3.3 隐私合规
    ...
  4. 动态分析
  5. Findings 与证据
  6. IOC
  7. 总结与建议
```

### 14.2 报告交互

P0：

- 章节折叠。
- 多级目录。
- 文件大小展示统一使用 B / KB / MB / GB 规则：不足 KB 用 B，不足 MB 用 KB，不足 GB 用 MB。
- 搜索框。
- 严重等级标签。
- Finding 证据展开。
- 一键复制证据。
- 打印样式。

P1：

- 按 Profile 过滤。
- 按严重等级过滤。
- 表格分页。
- 当前目录高亮。
- 导出 JSON 按钮。
- 误报忽略规则生成。

### 14.3 基础信息展示要求

必须吸收早期原型中的字段：

- 包名。
- 应用名。
- 版本名称。
- 版本号。
- 最低 SDK。
- 目标 SDK。
- 编译 SDK。
- Application 类。
- 启动 Activity。
- allowBackup。
- 原生架构。
- 图标。
- V1/V2/V3 签名。
- 签名算法。
- 证书指纹。
- apksigner 验证状态与失败原因。
- 签发者。
- 权限总数、危险权限、普通权限。
- Activity/Service/Receiver/Provider 数量。
- 文件树。
- SDK 列表。
- 加固类型。
- 异常 ZIP/文件名结构。
- 域名/IP/URL。
- 加解密算法、Cipher transformation、编码线索和弱配置。
- 明文字符串。
- App 类型识别。
- 动态加载、命令执行、TLS、WebView、Native Hook 和隐私 API 能力线索。
- 涉诈/灰产风险画像。

---

## 15. 外部工具与降级策略

| 工具 | 用途 | 必需 | 缺失时处理 |
|---|---|---:|---|
| dex2jar | DEX 转 JAR、补充 class 分析 | 可选 | 使用 androguard 的 DEX 类/方法/字符串结果 |
| aapt2 | Manifest / resources 解析 | 推荐 | 降级到 androguard / 内置 AXML |
| apksigner | 签名验证 | 推荐 | 降级到内置签名解析，标注能力降低 |
| jadx | Java 源码反编译 | 可选 | 只做 DEX 类/字符串分析 |
| apktool | 资源反编译 | 可选 | 不输出完整 smali/resources 还原 |
| smali/baksmali | DEX 汇编/反汇编 | 可选 | 使用 androguard 与 apktool；GitHub 下载项为源码包 |
| bundletool | AAB/APKS | AAB 时推荐 | AAB 深度能力降级 |
| adb | 动态分析 | dynamic 必需 | 跳过动态分析 |
| strace | syscall 动态分析 | deep 可选 | 跳过 syscall 维度 |
| frida | Hook 观测 | deep 可选 | 仅静态检测 Frida 线索 |
| readelf/llvm-readobj | SO 解析 | 可选 | 降级到字符串与文件名分析 |

### 15.1 项目本地工具目录

```text
tools/
├── .tool-versions.json
├── dex2jar/
├── apktool/
├── smali/
└── jadx/
```

`tools/` 为运行时下载目录，必须加入 `.gitignore`，不得把大型第三方二进制提交到仓库。版本清单记录下载来源和 SHA-256，`doctor` 与扫描报告展示安装状态。

---

## 16. 性能、安全与稳定性要求

### 16.1 性能目标

| 场景 | 目标 |
|---|---|
| 小型 APK < 50MB | 静态扫描 < 30s |
| 中型 APK 50-200MB | 静态扫描 < 90s |
| 大型 APK 200MB-1GB | 静态扫描 < 5min，允许跳过重型维度 |
| 动态 basic | < 2min |
| 动态 deep | 由用户配置超时，默认 10min |

### 16.2 安全处理

- ZIP Slip 防护。
- Zip Bomb 防护。
- 最大文件数限制。
- 最大解压体积限制。
- 临时目录隔离。
- 扫描结束清理。
- 不执行 APK 内代码。
- 动态分析必须用户显式开启。
- 报告和附件保留原始检测值；报告目录必须限制访问权限并由使用者安全保管。

### 16.3 异常处理

每个扫描器独立失败，不影响整体报告。输出：

```json
{
  "section_id": "native_inventory",
  "status": "error",
  "error": "readelf not found; fallback parser failed",
  "fallback_used": true
}
```

---

## 17. 测试与验收标准

### 17.1 测试样本目录

```text
tests/fixtures/
├── normal_app.apk
├── exported_components.apk
├── webview_bridge.apk
├── flutter_app.apk
├── react_native_app.apk
├── unity_game.apk
├── packed_app.apk
├── privacy_sensitive.apk
├── finance_like.apk
├── cheat_overlay.apk
├── cheat_native_hook.apk
├── cheat_script_update.apk
└── malformed_zip.apk
```

### 17.2 P0 验收

- 可以扫描普通 APK 并生成 JSON + HTML。
- HTML 有二级、三级目录。
- 任意 Profile 下通用基线不丢失。
- 基本信息、App 图标、签名、权限、组件、SDK、加固、异常结构、二次打包、域名、加解密、敏感信息、代码安全能力、App 类型、涉诈/灰产画像均有输出。
- SDK 规则编辑器可生成本地 HTML，规则 JSON 可导入/导出。
- `init` 能创建 `tools/` 并下载工具；普通 `sync` 不访问工具更新，显式参数才检查新版本。
- 加解密扫描能识别 AES/RSA/摘要/密钥设施、编码线索和弱算法配置。
- `cheat-analysis` 能输出外挂类型、Hook/注入/脚本/悬浮窗/自动点击/躲避手段线索。
- 每个 High 及以上 Finding 必须有 Evidence。
- 外部工具缺失时不崩溃，报告标注降级。

### 17.3 P1 验收

- 自动推荐 Profile。
- 支持多 Profile 合并。
- 支持动态 basic/standard。
- 支持规则同步。
- 支持忽略规则。
- 支持报告搜索和过滤。

---

## 18. 开发里程碑

### 18.1 MVP / P0

1. CLI 框架与项目骨架。
2. APK 解析、Manifest、DEX 字符串、文件树。
3. 基本信息、App 图标、签名、权限、组件、SDK、加固、异常结构、二次打包、域名、加解密、敏感信息、代码安全能力、App 类型、涉诈/灰产画像。
4. Finding/Evidence 模型。
5. Profile 机制基础版。
6. `app-recon`、`cheat-analysis`、`privacy-compliance` 三个 Profile。
7. JSON + HTML v5.6.1 报告；检测结果项在 HTML 中直接展示，只有全量字符串、动态日志、dumpsys 等大体量原始集合使用相对路径附件。
8. 测试样本与验收。

### 18.2 P1

1. AAB/APKS/XAPK。
2. Native SO 深度解析。
3. 动态 basic/standard。
4. 自动推荐 Profile。
5. 更多 Profile：finance/ecommerce/game/hybrid/sdk。
6. 报告过滤、复制证据、导出。

### 18.3 P2

1. Frida/strace 深度动态分析。
2. 规则市场/规则包更新。
3. 批量扫描趋势。
4. SARIF 输出。
5. Web UI。
6. 企业策略平台接入。

---

## 19. 给 AI 编程助手的实现要求

1. 先实现 P0，不要一次性铺开所有 Profile。
2. 所有扫描器必须继承 `BaseScanner`。
3. 所有输出必须转成 Pydantic 模型。
4. 不要把 Profile 写死到扫描器里，Profile 只在编排层生效。
5. 不要让任何 Profile 删除通用基线。
6. 所有文件解压必须使用安全解压函数。
7. 所有外部工具调用必须超时、捕获异常、记录 tool_status。
8. HTML 报告不能依赖外部 CDN；全量字符串附件必须使用报告目录内的安全相对路径。
9. 报告、Finding、Evidence 和附件中的检测值不得脱敏或掩码。
10. 每个 High/Critical Finding 必须包含 evidence。
11. 每次功能修改必须同步升级 `app_scan_cli/__init__.py`、`pyproject.toml` 和报告 schema 版本。
12. 每次行为变化必须同步更新 `doc/app-scan-cli_SPEC.md` 与相关原型。
13. 完成验证后自动提交 Git；下载的 `tools/`、扫描报告、`data/` 运行缓存和真实样本不得进入提交；`rules/app-scan-cli.db` 作为规则库必须随规则变更提交。

---

## 20. v5.6.1 设计结论

v5.6.1 的核心是：

```text
完整通用基线能力
  +
项目本地工具下载与显式更新
  +
加解密与代码安全能力识别
  +
目录/文件可辨识的安全文件树
  +
低误报网络资产分类页签
  +
原始值展示与 HTML 全量检测项
  +
包名白名单降噪
  +
App 图标与统一文件大小展示
  +
图标/签名工具链增强
  +
二次打包 / 签名绕过维度
  +
SignatureKiller 与主流 SDK/Hook 内置规则
  +
SDK 聚合降噪与本地规则编辑器
  +
异常结构 / 反侦察洞察
  +
涉诈 / 灰产风险画像
  +
报告明暗主题与可复制标题
  +
多 Profile 专题分析能力
  +
二/三级目录报告结构
  +
统一 Finding/Evidence/IOC 模型
  +
丰富基础信息与证据化报告
```

最终产品既可以作为普通 APK 侦察画像工具，也可以通过 Profile 生成隐私合规、游戏安全、外挂分析、金融风险、SDK 供应链等专题报告。Profile 是增强层，不是替代层；报告必须同时具备“全量画像”和“专题洞察”。
