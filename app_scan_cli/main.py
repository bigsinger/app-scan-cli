from __future__ import annotations
from pathlib import Path
from typing import Optional
import zipfile
import typer
from rich.console import Console
from rich.table import Table

from app_scan_cli import __version__
from app_scan_cli.core.apk_parser import ApkParser
from app_scan_cli.core.orchestrator import ScanOrchestrator
from app_scan_cli.core.workspace import Workspace
from app_scan_cli.db.migrations import init_database
from app_scan_cli.db.session import get_connection
from app_scan_cli.integrations.tool_manager import ToolManager, ToolStatus
from app_scan_cli.config.package_whitelist import render_default_whitelist_file
from app_scan_cli.reports.json_generator import JSONGenerator
from app_scan_cli.reports.html_renderer import HTMLRenderer
from app_scan_cli.reports.artifact_writer import ArtifactWriter
from app_scan_cli.scanners import COMMON_SCANNERS
from app_scan_cli.utils.logging import setup_logger

app = typer.Typer(
    name="app-scan-cli",
    help="Android App Reconnaissance & Profile Analysis CLI",
    no_args_is_help=True,
)
console = Console()
logger = setup_logger()
# Default workspace uses project-relative paths
_ws_default = Workspace()
sdk_rules_app = typer.Typer(help="SDK rule editor and JSON import/export")
app.add_typer(sdk_rules_app, name="sdk-rules")

# ---- scan command ----

@app.command()
def scan(
    target: str = typer.Argument(..., help="APK/AAB file path"),
    profile: list[str] = typer.Option(["app-recon"], "--profile", help="Profile(s) to use"),
    dynamic: bool = typer.Option(False, "--dynamic", help="Enable dynamic analysis"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output directory"),
    json_report: bool = typer.Option(True, "--json-report/--no-json-report", help="Generate JSON"),
    html_report: bool = typer.Option(True, "--html/--no-html", help="Generate HTML"),
    force: bool = typer.Option(False, "--force", help="Overwrite existing report"),
    evidence_level: str = typer.Option(
        "basic",
        "--evidence-level",
        help="Evidence detail: basic or full",
    ),
    whitelist: list[str] = typer.Option(
        [],
        "--whitelist",
        "-w",
        help="Extra package whitelist pattern, supports * wildcard. Repeatable.",
    ),
    whitelist_file: Optional[str] = typer.Option(
        None,
        "--whitelist-file",
        help="Package whitelist file, one wildcard pattern per line.",
    ),
    default_whitelist: bool = typer.Option(
        True,
        "--default-whitelist/--no-default-whitelist",
        help="Use built-in Android and mainstream SDK package whitelist.",
    ),
    home: Optional[str] = typer.Option(None, "--home", help="Data directory"),
):
    """Scan an APK/AAB file for reconnaissance."""
    target_path = Path(target)
    if not target_path.exists():
        console.print(f"[red][ERROR] File not found: {target}[/red]")
        raise typer.Exit(1)
    if not target_path.is_file():
        console.print("[red][ERROR] Directory scanning is not implemented in this version[/red]")
        raise typer.Exit(2)
    if target_path.suffix.lower() not in ApkParser.SUPPORTED_EXT:
        supported = ", ".join(sorted(ApkParser.SUPPORTED_EXT))
        console.print(f"[red][ERROR] Unsupported input type. Expected: {supported}[/red]")
        raise typer.Exit(2)
    if evidence_level not in {"basic", "full"}:
        console.print("[red][ERROR] --evidence-level must be basic or full[/red]")
        raise typer.Exit(2)

    console.print(f"[bold green]Scanning:[/bold green] {target_path.name}")

    # Initialize orchestrator
    orch = ScanOrchestrator(home)
    
    # Register common baseline scanners
    for scanner_cls in COMMON_SCANNERS:
        orch.register_scanner(scanner_cls(), "common")

    # Run scan
    options = {
        "profiles": profile,
        "dynamic": dynamic,
        "exclude_sections": [],
        "keep_workspace": evidence_level == "full",
        "evidence_level": evidence_level,
        "default_whitelist": default_whitelist,
        "whitelist_patterns": whitelist,
        "whitelist_file": whitelist_file,
    }
    try:
        report = orch.scan(target_path, options)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        console.print(f"[red][ERROR] Scan failed: {exc}[/red]")
        raise typer.Exit(1) from exc

    # Output directory
    if output:
        out_dir = Path(output)
    else:
        scan_id = report.meta.get("scan_id", "scan_result")
        out_dir = orch.workspace.get_reports_dir() / scan_id
    
    if out_dir.exists() and not force:
        console.print("[red][ERROR] Output dir exists, use --force to overwrite[/red]")
        raise typer.Exit(1)
    out_dir.mkdir(parents=True, exist_ok=True)

    attachment_paths = ArtifactWriter().write(report, out_dir)
    if attachment_paths:
        console.print(f"[green][OK] Attachments:[/green] {len(attachment_paths)} files")

    # Save JSON
    json_gen = JSONGenerator()
    if json_report:
        json_path = json_gen.save(report, out_dir)
        console.print(f"[green][OK] JSON:[/green] {json_path}")

    # Generate HTML
    if html_report:
        html_renderer = HTMLRenderer()
        html_path = html_renderer.render(report.to_dict(), out_dir)
        console.print(f"[green][OK] HTML:[/green] {html_path}")

    # Print summary
    summary = report.summary
    console.print()
    table = Table(title="扫描摘要")
    table.add_column("维度", style="cyan")
    table.add_column("总数", style="yellow")
    table.add_column("状态", style="green")
    table.add_row("扫描维度", str(summary.get("total_sections", 0)),
                  "OK" if summary.get("errors", 0) == 0 else "WARN")
    table.add_row("Findings", str(summary.get("total_findings", 0)), "INFO")
    table.add_row("IOC", str(summary.get("total_iocs", 0)), "INFO")
    console.print(table)


# ---- init command ----

@app.command()
def init(
    force: bool = typer.Option(False, "--force", help="Force re-initialize"),
    tools: bool = typer.Option(True, "--tools/--no-tools", help="Download project-local tools"),
    home: Optional[str] = typer.Option(None, "--home", help="Data directory"),
):
    """Initialize data directory, database, and project-local tools."""
    ws = Workspace(home) if home else _ws_default
    db_path = ws.get_db_path()
    db_existed = db_path.exists()

    conn = init_database(db_path)
    conn.close()
    db_action = "verified" if db_existed and not force else "initialized"
    console.print(f"[green][OK] Database {db_action}:[/green] {db_path}")
    console.print(f"[green][OK] Data directory:[/green] {ws.data_dir}")

    whitelist_path = ws.get_package_whitelist_path()
    if force or not whitelist_path.exists():
        whitelist_path.write_text(render_default_whitelist_file(), encoding="utf-8")
        console.print(f"[green][OK] Package whitelist initialized:[/green] {whitelist_path}")
    else:
        console.print(f"[green][OK] Package whitelist verified:[/green] {whitelist_path}")

    if tools:
        console.print(f"[cyan]Preparing tools in {ws.get_tools_dir()}…[/cyan]")
        with ToolManager(
            ws.get_tools_dir(),
            notifier=lambda message: console.print(f"[cyan]  {message}[/cyan]"),
        ) as manager:
            statuses = manager.ensure_tools(force=force)
        _print_tool_statuses(statuses)
        if any(status.status == "failed" for status in statuses):
            raise typer.Exit(1)


# ---- sync command ----

@app.command()
def sync(
    sync_type: str = typer.Option(
        "sdk",
        "--type",
        help="What to sync: sdk, rules, profiles, tools, all",
    ),
    update_tools: bool = typer.Option(
        False,
        "--update-tools",
        help="Check and update the project-local toolset",
    ),
    home: Optional[str] = typer.Option(None, "--home", help="Data directory"),
):
    """Sync rules; tools are updated only when explicitly requested."""
    ws = Workspace(home) if home else _ws_default
    db_path = ws.get_db_path()
    valid_types = {"sdk", "rules", "profiles", "tools", "all"}
    if sync_type not in valid_types:
        console.print(f"[red][ERROR] Unknown sync type: {sync_type}[/red]")
        raise typer.Exit(2)

    requires_db = sync_type in {"sdk", "rules", "profiles", "all"}
    if requires_db and not db_path.exists():
        console.print("[red][ERROR] Database not found. Run 'app-scan-cli init' first.[/red]")
        raise typer.Exit(1)

    if requires_db:
        conn = get_connection(db_path)
        from app_scan_cli.db.repositories import RuleRepository
        repo = RuleRepository(conn)

        if sync_type in ("sdk", "rules", "all"):
            _sync_sdk_rules(repo, ws, console)

        if sync_type in ("profiles", "rules", "all"):
            _sync_app_type_rules(repo, console)
        conn.close()

    if update_tools or sync_type == "tools":
        console.print(f"[cyan]Checking tools in {ws.get_tools_dir()}…[/cyan]")
        with ToolManager(
            ws.get_tools_dir(),
            notifier=lambda message: console.print(f"[cyan]  {message}[/cyan]"),
        ) as manager:
            statuses = manager.ensure_tools(update=True)
        _print_tool_statuses(statuses)
        if any(status.status == "failed" for status in statuses):
            raise typer.Exit(1)

    console.print("[green][OK] Sync completed[/green]")


def _sync_sdk_rules(repo, ws, console):
    """Import LibChecker-Rules rules.db into local database."""
    import sqlite3, os

    console.print("[cyan]Syncing SDK rules from LibChecker-Rules...[/cyan]")

    # Check local copy
    local_rules_db = Path("/f/osopen/APKInfo/bin/tool/LibChecker-Rules-master/cloud/rules/v3/rules.db")
    if not local_rules_db.exists():
        console.print("[yellow][WARN] Local LibChecker-Rules not found, checking cache...[/yellow]")
        local_rules_db = ws.get_rules_cache_dir() / "rules.db"

    if not local_rules_db.exists():
        console.print("[red][ERROR] No LibChecker-Rules database found. Place rules.db in cache/rules/[/red]")
        console.print("[yellow]  Download from: https://github.com/LibChecker/LibChecker-Rules[/yellow]")
        return

    try:
        src_conn = sqlite3.connect(str(local_rules_db))
        src_cur = src_conn.cursor()
        src_cur.execute("SELECT name, label, type, isRegexRule, regexName FROM rules_table")
        rows = src_cur.fetchall()
        src_conn.close()

        # Clear existing and bulk insert
        repo.clear_sdk_rules()
        rules = []
        for row in rows:
            name, label, mtype, is_regex, regex_name = row
            # Match type mapping:
            # 0=NATIVE, 1=SERVICE, 2=ACTIVITY, 3=RECEIVER, 4=PROVIDER, 5=DEX, 6=STATIC
            rules.append((name, label, mtype, is_regex, regex_name or "", ""))

        count = repo.bulk_insert_sdk_rules(rules)
        console.print(f"[green][OK] Imported {count} SDK rules from LibChecker-Rules[/green]")
    except Exception as e:
        console.print(f"[red][ERROR] Failed to import SDK rules: {e}[/red]")


def _sync_app_type_rules(repo, console):
    """Insert default app type detection rules."""
    rules = [
        # cheat_tool
        ("cheat_tool", "file", "assets/inject/", 0, 0.8, "注入器目录"),
        ("cheat_tool", "file", "libsubstrate.so", 0, 0.9, "Substrate Hook 框架"),
        ("cheat_tool", "so", "libsubstrate.so", 0, 0.9, "Substrate Hook 框架"),
        ("cheat_tool", "class", "Lcom/android/speedhack", 0, 0.85, "加速器"),
        # game
        ("game", "file", "libunity.so", 0, 0.95, "Unity 引擎"),
        ("game", "file", "libil2cpp.so", 0, 0.95, "Unity IL2CPP"),
        ("game", "file", "libcocos2d", 1, 0.85, "Cocos2d 引擎"),
        # flutter
        ("flutter", "so", "libflutter.so", 0, 0.95, "Flutter 引擎"),
        ("flutter", "file", "libflutter.so", 0, 0.95, "Flutter 引擎"),
        # react_native
        ("react_native", "so", "libreactnativejnifb.so", 0, 0.85, "React Native"),
        # xposed
        ("xposed", "file", "assets/xposed_init", 0, 0.95, "Xposed 插件"),
        ("xposed", "class", "Lde/robv/android/xposed", 0, 0.9, "Xposed API"),
        # finance
        ("finance", "class", "Lokhttp3/CertificatePinner", 0, 0.7, "SSL Pinning"),
        # ecommerce
        ("ecommerce", "class", "Lcom/alipay", 0, 0.7, "支付宝支付"),
        ("ecommerce", "class", "Lcom/tencent/mm/opensdk", 0, 0.7, "微信支付"),
        # social
        ("social", "class", "Lio/rong", 0, 0.7, "融云 IM SDK"),
        ("social", "class", "Lcom/netease/nim", 0, 0.7, "网易云信"),
        # quickapp
        ("quickapp", "class", "Lorg/hapjs", 0, 0.8, "快应用"),
    ]
    count = repo.bulk_insert_app_type_rules(rules)
    console.print(f"[green][OK] Inserted {count} app type detection rules[/green]")


# ---- doctor command ----

@app.command()
def doctor(
    json_output: bool = typer.Option(False, "--json", help="JSON output"),
    home: Optional[str] = typer.Option(None, "--home", help="Data directory"),
):
    """Check environment and dependencies."""
    ws = Workspace(home) if home else _ws_default
    checks = []

    # Python version
    import sys
    py_ok = sys.version_info >= (3, 11)
    checks.append(("Python", f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}", py_ok))

    # Database
    db_path = ws.get_db_path()
    db_ok = db_path.exists()
    checks.append(("Database", str(db_path), db_ok))

    # androguard
    try:
        import androguard
        checks.append(("androguard", androguard.__version__, True))
    except ImportError:
        checks.append(("androguard", "NOT INSTALLED", False))

    # LibChecker rules
    rules_count = 0
    if db_ok:
        try:
            conn = get_connection(db_path)
            cur = conn.execute("SELECT COUNT(*) FROM sdk_rules")
            rules_count = cur.fetchone()[0]
        except Exception:
            pass
    checks.append(("SDK Rules", f"{rules_count} rules", rules_count > 0))

    with ToolManager(ws.get_tools_dir()) as manager:
        tool_statuses = manager.inventory()
    for status in tool_statuses:
        value = f"{status.version or 'not installed'}"
        if status.message:
            value += f" ({status.message})"
        checks.append((f"Tool: {status.tool_id}", value, status.status == "present"))

    # Display
    if json_output:
        import json
        console.print(json.dumps(
            [{"name": n, "value": v, "ok": ok} for n, v, ok in checks],
            indent=2, ensure_ascii=False
        ))
    else:
        table = Table(title="环境检查")
        table.add_column("检查项", style="cyan")
        table.add_column("结果", style="yellow")
        table.add_column("状态", style="green")
        for name, value, ok in checks:
            table.add_row(name, value, "OK" if ok else "FAIL")
        console.print(table)


# ---- profile command ----

@app.command()
def profile(
    action: str = typer.Argument("list", help="list/show/explain"),
    profile_id: Optional[str] = typer.Option(None, "--id", help="Profile ID"),
):
    """List or show profile definitions."""
    profiles = {
        "app-recon": {"name": "通用侦察画像", "scanners": "全部通用基线", "desc": "默认 profile，执行全部通用基线扫描"},
        "cheat-analysis": {"name": "外挂分析", "scanners": "Hook/注入/脚本/悬浮窗/自动点击", "desc": "游戏外挂/修改器/脚本辅助分析"},
        "game-security": {"name": "游戏安全", "scanners": "引擎/热更新/反调试/外挂攻击面", "desc": "游戏安全风险评估"},
        "privacy-compliance": {"name": "隐私合规", "scanners": "权限/SDK/隐私策略/设备标识", "desc": "隐私合规预审"},
        "finance-risk": {"name": "金融风险", "scanners": "SSL Pinning/加密/Root检测", "desc": "金融 App 安全画像"},
        "ecommerce-risk": {"name": "电商风险", "scanners": "支付 SDK/WebView 安全", "desc": "电商 App 安全画像"},
        "social-im": {"name": "社交/IM", "scanners": "IM SDK/WebSocket/XMPP", "desc": "社交 App 通信分析"},
        "hybrid-webview": {"name": "Hybrid/WebView", "scanners": "WebView 桥/JS 接口/混合内容", "desc": "Hybrid App 安全分析"},
        "sdk-supply-chain": {"name": "SDK 供应链", "scanners": "SDK 厂商/版本链/隐私 SDK", "desc": "三方 SDK 供应链画像"},
    }

    if action == "list":
        table = Table(title="Profile 定义列表")
        table.add_column("Profile ID", style="cyan")
        table.add_column("名称", style="green")
        table.add_column("扫描器", style="yellow")
        table.add_column("说明", style="white")
        for pid, info in profiles.items():
            table.add_row(pid, info["name"], info["scanners"], info["desc"])
        console.print(table)
    elif action == "show" and profile_id:
        info = profiles.get(profile_id)
        if info:
            console.print(f"[bold cyan]{profile_id}[/bold cyan]: {info['name']}")
            console.print(f"  扫描器: {info['scanners']}")
            console.print(f"  说明: {info['desc']}")
        else:
            console.print(f"[red]Unknown profile: {profile_id}[/red]")
    else:
        console.print("[yellow]Usage: app-scan-cli profile [list|show] [--id PROFILE][/yellow]")


# ---- report command ----

@app.command()
def report(
    action: str = typer.Argument("list", help="render/list"),
    json_path: Optional[str] = typer.Option(None, "--json", help="Path to result.json"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output dir"),
):
    """Render or list scan reports."""
    from app_scan_cli.reports.json_generator import JSONGenerator
    from app_scan_cli.reports.html_renderer import HTMLRenderer

    if action == "render":
        if not json_path:
            console.print("[red][ERROR] --json is required for render action[/red]")
            return
        jp = Path(json_path)
        if not jp.exists():
            console.print(f"[red][ERROR] File not found: {jp}[/red]")
            return

        json_gen = JSONGenerator()
        report = json_gen.load(jp)

        out_dir = Path(output) if output else jp.parent
        ArtifactWriter().copy_existing(report, jp.parent, out_dir)
        renderer = HTMLRenderer()
        html_path = renderer.render(report.to_dict(), out_dir)
        console.print(f"[green][OK] HTML report: {html_path}[/green]")

    elif action == "list":
        ws = Workspace()
        reports_dir = ws.get_reports_dir()
        if reports_dir.exists():
            for d in sorted(reports_dir.iterdir()):
                if d.is_dir():
                    json_f = d / "result.json"
                    html_f = d / "report.html"
                    status = "OK" if html_f.exists() else "JSON"
                    console.print(f"  {status} {d.name}")
        else:
            console.print("[yellow]No reports yet[/yellow]")
    else:
        console.print("[yellow]Usage: app-scan-cli report [render|list][/yellow]")


# ---- sdk-rules command ----

@sdk_rules_app.command("editor")
def sdk_rules_editor(
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output HTML path"),
    open_browser: bool = typer.Option(False, "--open", help="Open generated editor in browser"),
):
    """Generate the standalone local SDK rule editor HTML."""
    from app_scan_cli.rule_editor.editor import write_sdk_rule_editor
    import webbrowser

    out_path = Path(output) if output else Workspace.project_root() / "tools" / "sdk-rule-editor.html"
    html_path = write_sdk_rule_editor(out_path)
    console.print(f"[green][OK] SDK rule editor:[/green] {html_path}")
    if open_browser:
        webbrowser.open(html_path.resolve().as_uri())


@sdk_rules_app.command("export")
def sdk_rules_export(
    output: str = typer.Argument("sdk-rules.json", help="Output JSON path"),
    include_disabled: bool = typer.Option(False, "--include-disabled", help="Include disabled rules"),
    home: Optional[str] = typer.Option(None, "--home", help="Data directory"),
):
    """Export SDK rules from local database to JSON."""
    from app_scan_cli.rules.sdk_rule_io import save_rules_file
    from app_scan_cli.db.repositories import RuleRepository

    ws = Workspace(home) if home else _ws_default
    db_path = ws.get_db_path()
    if not db_path.exists():
        console.print("[red][ERROR] Database not found. Run 'app-scan-cli init' first.[/red]")
        raise typer.Exit(1)
    conn = get_connection(db_path)
    try:
        rules = RuleRepository(conn).export_sdk_rules(include_disabled=include_disabled)
    finally:
        conn.close()
    path = save_rules_file(output, rules)
    console.print(f"[green][OK] Exported {len(rules)} SDK rules:[/green] {path}")


@sdk_rules_app.command("import")
def sdk_rules_import(
    input_path: str = typer.Argument(..., help="Input JSON path from editor"),
    clear: bool = typer.Option(False, "--clear", help="Clear existing SDK rules before import"),
    home: Optional[str] = typer.Option(None, "--home", help="Data directory"),
):
    """Import SDK rules JSON into local database."""
    from app_scan_cli.rules.sdk_rule_io import load_rules_file
    from app_scan_cli.db.repositories import RuleRepository

    path = Path(input_path)
    if not path.exists():
        console.print(f"[red][ERROR] File not found: {path}[/red]")
        raise typer.Exit(1)
    ws = Workspace(home) if home else _ws_default
    db_path = ws.get_db_path()
    if not db_path.exists():
        conn = init_database(db_path)
    else:
        conn = get_connection(db_path)
    try:
        rules = load_rules_file(path)
        count = RuleRepository(conn).insert_sdk_rule_dicts(rules, clear_existing=clear)
    finally:
        conn.close()
    console.print(f"[green][OK] Imported {count} SDK rules[/green]")


# ---- version ----

def version_callback(value: bool):
    if value:
        console.print(f"app-scan-cli v{__version__}")
        raise typer.Exit()

@app.callback()
def main_options(
    version: bool = typer.Option(False, "--version", callback=version_callback, help="Show version"),
):
    pass


def _print_tool_statuses(statuses: list[ToolStatus]):
    table = Table(title="项目工具集")
    table.add_column("工具", style="cyan")
    table.add_column("版本", style="yellow")
    table.add_column("状态", style="green")
    table.add_column("位置/说明", style="white")
    for status in statuses:
        ok = status.status in {"installed", "current", "present"}
        detail = status.path
        if status.message:
            detail = f"{detail} · {status.message}" if detail else status.message
        table.add_row(
            status.tool_id,
            status.version or "—",
            ("OK " if ok else "FAIL ") + status.status,
            detail,
        )
    console.print(table)


if __name__ == "__main__":
    app()
