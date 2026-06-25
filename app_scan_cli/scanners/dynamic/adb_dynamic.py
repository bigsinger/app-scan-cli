from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any
import json
import re
import shutil
import subprocess
import time

from app_scan_cli.models.artifact import ScanArtifact
from app_scan_cli.models.common import ScanContext
from app_scan_cli.models.evidence import Evidence
from app_scan_cli.models.finding import Finding, FindingLocation
from app_scan_cli.models.ioc import IOC
from app_scan_cli.models.section import ScanSection
from app_scan_cli.scanners.base import BaseScanner


LOGCAT_LINE_LIMITS = {
    "basic": 800,
    "standard": 1500,
    "deep": 3000,
}
SUSPICIOUS_LOG_KEYWORDS = (
    "fatal exception",
    "androidruntime",
    "crash",
    "anr",
    "frida",
    "xposed",
    "substrate",
    "magisk",
    "root",
    "emulator",
    "debugger",
    "ptrace",
    "hook",
    "anti",
    "signature",
    "verify",
)
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class CommandResult:
    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    elapsed_ms: int

    @property
    def text(self) -> str:
        return "\n".join(part for part in (self.stdout, self.stderr) if part)

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "elapsed_ms": self.elapsed_ms,
        }


class AdbDynamicScanner(BaseScanner):
    section_id = "dynamic"
    section_name = "动态分析 / adb 运行时采集"

    def scan(self, ctx: ScanContext) -> ScanSection:
        depth = str(ctx.options.get("dynamic_depth", "basic") or "basic").lower()
        if depth not in LOGCAT_LINE_LIMITS:
            depth = "basic"
        adb = self._resolve_adb(ctx)
        package_name = self._package_name(ctx)
        launch_activity = str(ctx.manifest.get("launch_activity", "")) if isinstance(ctx.manifest, dict) else ""
        artifacts: list[ScanArtifact] = []
        findings: list[Finding] = []
        evidence: list[Evidence] = []
        iocs: list[IOC] = []

        if not adb:
            data = {
                "enabled": True,
                "depth": depth,
                "adb_available": False,
                "status": "adb_not_found",
                "message": "未找到 adb，可通过 --adb 指定路径或加入 PATH。",
            }
            return ScanSection(
                section_id=self.section_id,
                section_name=self.section_name,
                status="done",
                data=data,
                items_count=0,
                summary="动态分析未执行：adb 不可用",
            )

        adb_version = self._run([adb, "version"], timeout=10)
        devices_result = self._run([adb, "devices"], timeout=10)
        devices = self._parse_devices(devices_result.stdout)
        data: dict[str, Any] = {
            "enabled": True,
            "depth": depth,
            "adb_available": True,
            "adb_path": adb,
            "adb_version": self._first_line(adb_version.text),
            "devices": devices,
            "device_count": len(devices),
            "package_name": package_name,
            "launch_activity": launch_activity,
        }
        if not devices:
            data["status"] = "no_device"
            data["message"] = "adb 可用，但未发现在线设备或模拟器。"
            return ScanSection(
                section_id=self.section_id,
                section_name=self.section_name,
                status="done",
                data=data,
                items_count=0,
                summary="动态分析未执行：无在线设备",
            )

        serial = devices[0]["serial"]
        data["selected_device"] = serial
        prefix = [adb, "-s", serial]

        if package_name:
            self._run(prefix + ["shell", "logcat", "-c"], timeout=10)

        install_result = self._run(prefix + ["install", "-r", "-d", str(ctx.target_path)], timeout=120)
        install_success = install_result.returncode == 0 and "success" in install_result.text.lower()
        data["install"] = self._command_summary(install_result, success=install_success)

        existing_package = False
        if package_name:
            pm_path = self._run(prefix + ["shell", "pm", "path", package_name], timeout=15)
            existing_package = pm_path.returncode == 0 and "package:" in pm_path.stdout
            data["pm_path"] = self._command_summary(pm_path, success=existing_package)

        launched = False
        launch_result = None
        if package_name and install_success:
            launch_result = self._run(
                prefix + ["shell", "monkey", "-p", package_name, "-c", "android.intent.category.LAUNCHER", "1"],
                timeout=30,
            )
            launched = launch_result.returncode == 0 and "events injected: 1" in launch_result.text.lower()
            data["launch"] = self._command_summary(launch_result, success=launched)
            time.sleep(4 if depth == "basic" else 7)
        elif not package_name:
            data["launch"] = {"success": False, "reason": "manifest 中未解析出包名"}
        elif existing_package:
            data["launch"] = {
                "success": False,
                "reason": "本次安装失败；为避免误分析设备上已有同包名应用，未启动旧包。",
            }
        else:
            data["launch"] = {"success": False, "reason": "安装失败且设备上未发现同包名应用"}

        process_result = None
        pid = ""
        if package_name:
            process_result = self._run(prefix + ["shell", "pidof", package_name], timeout=10)
            pid = process_result.stdout.strip().split()[0] if process_result.stdout.strip() else ""
            data["process"] = {
                "running": bool(pid),
                "pid": pid,
                "raw": self._command_summary(process_result, success=bool(pid)),
            }
        else:
            data["process"] = {"running": False, "pid": "", "raw": {}}

        logcat_limit = LOGCAT_LINE_LIMITS[depth]
        logcat_result = self._run(prefix + ["shell", "logcat", "-d", "-t", str(logcat_limit), "-v", "time"], timeout=30)
        logcat_text = logcat_result.text
        log_signals = self._summarize_logcat(logcat_text)
        data["logcat"] = log_signals
        artifacts.append(ScanArtifact(
            relative_path="attachments/dynamic-logcat.txt",
            media_type="text/plain",
            title="动态 logcat",
            description=f"adb logcat -d -t {logcat_limit} -v time 输出",
            content=logcat_text,
        ))

        network_text = ""
        if depth in {"standard", "deep"}:
            ss_result = self._run(prefix + ["shell", "ss", "-tunp"], timeout=20)
            if ss_result.returncode != 0 or not ss_result.stdout.strip():
                ss_result = self._run(prefix + ["shell", "netstat", "-tunp"], timeout=20)
            network_text = ss_result.text
            data["network"] = {
                "command": ss_result.command,
                "success": ss_result.returncode == 0,
                "items": self._parse_network(network_text, pid=pid, package_name=package_name),
                "note": "设备级网络快照；非 root 设备上不一定能映射到具体 App 进程。",
            }
            artifacts.append(ScanArtifact(
                relative_path="attachments/dynamic-network.txt",
                media_type="text/plain",
                title="动态网络快照",
                description="adb shell ss/netstat 输出",
                content=network_text,
            ))

            if package_name:
                dumpsys_package = self._run(prefix + ["shell", "dumpsys", "package", package_name], timeout=30)
                artifacts.append(ScanArtifact(
                    relative_path="attachments/dynamic-dumpsys-package.txt",
                    media_type="text/plain",
                    title="dumpsys package",
                    description=f"dumpsys package {package_name}",
                    content=dumpsys_package.text,
                ))
                data["dumpsys_package"] = self._command_summary(dumpsys_package, success=dumpsys_package.returncode == 0)

            dumpsys_top = self._run(prefix + ["shell", "dumpsys", "activity", "top"], timeout=30)
            artifacts.append(ScanArtifact(
                relative_path="attachments/dynamic-dumpsys-activity-top.txt",
                media_type="text/plain",
                title="dumpsys activity top",
                description="dumpsys activity top 输出",
                content=dumpsys_top.text,
            ))
            data["dumpsys_activity_top"] = self._command_summary(dumpsys_top, success=dumpsys_top.returncode == 0)

        if depth == "deep" and package_name:
            filesystem = self._run(
                prefix + ["shell", "sh", "-c", f"run-as {self._shell_quote(package_name)} ls -R files cache 2>&1"],
                timeout=30,
            )
            artifacts.append(ScanArtifact(
                relative_path="attachments/dynamic-run-as-files.txt",
                media_type="text/plain",
                title="run-as 文件快照",
                description="run-as 包名 ls -R files cache 输出；失败也保留原始错误。",
                content=filesystem.text,
            ))
            data["filesystem"] = self._command_summary(filesystem, success=filesystem.returncode == 0)

        data["artifacts"] = [artifact.to_metadata() for artifact in artifacts]
        data["status"] = "completed"

        findings, evidence, iocs = self._build_findings_and_iocs(
            ctx,
            data=data,
            install_success=install_success,
            launched=launched,
            log_signals=log_signals,
        )

        summary = self._summary(data, install_success=install_success, launched=launched)
        return ScanSection(
            section_id=self.section_id,
            section_name=self.section_name,
            status="done",
            data=data,
            items_count=len(log_signals.get("suspicious_lines", [])) + len(data.get("network", {}).get("items", [])),
            summary=summary,
            artifacts=artifacts,
            findings=findings,
            evidence=evidence,
            iocs=iocs,
        )

    @staticmethod
    def _resolve_adb(ctx: ScanContext) -> str:
        explicit = str(ctx.options.get("adb_path", "") or "").strip()
        if explicit:
            path = Path(explicit)
            return str(path) if path.exists() else explicit
        found = shutil.which("adb")
        return found or ""

    @staticmethod
    def _package_name(ctx: ScanContext) -> str:
        if not isinstance(ctx.manifest, dict):
            return ""
        return str(ctx.manifest.get("basic", {}).get("package_name", "") or "")

    @staticmethod
    def _run(command: list[str], *, timeout: int) -> CommandResult:
        start = time.perf_counter()
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            elapsed = int((time.perf_counter() - start) * 1000)
            return CommandResult(command, completed.returncode, completed.stdout, completed.stderr, elapsed)
        except subprocess.TimeoutExpired as exc:
            elapsed = int((time.perf_counter() - start) * 1000)
            stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else str(exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else str(exc.stderr or "")
            return CommandResult(command, 124, stdout, stderr or f"timeout after {timeout}s", elapsed)
        except OSError as exc:
            elapsed = int((time.perf_counter() - start) * 1000)
            return CommandResult(command, 127, "", str(exc), elapsed)

    @staticmethod
    def _parse_devices(output: str) -> list[dict[str, str]]:
        devices = []
        for line in output.splitlines()[1:]:
            parts = line.strip().split()
            if len(parts) >= 2 and parts[1] == "device":
                devices.append({"serial": parts[0], "state": parts[1]})
        return devices

    @staticmethod
    def _command_summary(result: CommandResult, *, success: bool) -> dict[str, Any]:
        return {
            "success": success,
            "returncode": result.returncode,
            "elapsed_ms": result.elapsed_ms,
            "stdout": result.stdout[-4000:],
            "stderr": result.stderr[-4000:],
            "command": result.command,
        }

    @staticmethod
    def _first_line(value: str) -> str:
        for line in value.splitlines():
            if line.strip():
                return line.strip()
        return ""

    def _summarize_logcat(self, logcat_text: str) -> dict[str, Any]:
        lines = logcat_text.splitlines()
        suspicious = []
        cleartext_urls = []
        hosts = set()
        ips = set()
        for line in lines:
            lower = line.lower()
            if any(keyword in lower for keyword in SUSPICIOUS_LOG_KEYWORDS):
                suspicious.append(line)
            for url in URL_RE.findall(line):
                if url.lower().startswith("http://"):
                    cleartext_urls.append(url)
                host = self._host_from_url(url)
                if host:
                    hosts.add(host)
            for host in HOST_RE.findall(line):
                hosts.add(host)
            for ip in IP_RE.findall(line):
                if self._valid_ip(ip):
                    ips.add(ip)
        return {
            "line_count": len(lines),
            "suspicious_count": len(suspicious),
            "suspicious_lines": suspicious[:100],
            "cleartext_urls": sorted(set(cleartext_urls))[:100],
            "hosts": sorted(hosts)[:100],
            "ips": sorted(ips)[:100],
        }

    @staticmethod
    def _host_from_url(url: str) -> str:
        try:
            without_scheme = url.split("://", 1)[1]
        except IndexError:
            return ""
        return without_scheme.split("/", 1)[0].split(":", 1)[0].strip().lower()

    @staticmethod
    def _valid_ip(value: str) -> bool:
        try:
            return all(0 <= int(part) <= 255 for part in value.split("."))
        except ValueError:
            return False

    def _parse_network(self, text: str, *, pid: str, package_name: str) -> list[dict[str, str]]:
        items = []
        seen = set()
        for line in text.splitlines():
            lower = line.lower()
            if pid and pid not in line and package_name.lower() not in lower:
                continue
            ips = IP_RE.findall(line)
            if not ips:
                continue
            key = line.strip()
            if key in seen:
                continue
            seen.add(key)
            items.append({
                "raw": key,
                "ips": ", ".join(ip for ip in ips if self._valid_ip(ip)),
                "scope": "app_pid" if pid and pid in line else "device_snapshot",
            })
            if len(items) >= 100:
                break
        return items

    def _build_findings_and_iocs(
        self,
        ctx: ScanContext,
        *,
        data: dict[str, Any],
        install_success: bool,
        launched: bool,
        log_signals: dict[str, Any],
    ) -> tuple[list[Finding], list[Evidence], list[IOC]]:
        findings = []
        evidence = []
        iocs = []
        package_name = str(data.get("package_name", ""))

        if not install_success:
            evidence_id = f"evidence.dynamic.install.{ctx.scan_id}"
            install_text = "\n".join(
                part for part in (
                    data.get("install", {}).get("stdout", ""),
                    data.get("install", {}).get("stderr", ""),
                )
                if part
            )
            evidence.append(Evidence(
                evidence_id=evidence_id,
                type="adb_install",
                source_file="adb install",
                extractor=self.__class__.__name__,
                snippet=install_text,
                matched_pattern="install_failed",
                confidence=0.86,
                context="adb 安装结果",
            ))
            severity = "high" if "INSTALL_PARSE_FAILED" in install_text or "INVALID_APK" in install_text else "medium"
            findings.append(Finding(
                finding_id=f"dynamic.install_failed.{ctx.scan_id}",
                title="动态安装失败或被设备拒绝",
                description="样本无法通过 adb install 正常安装；可能是签名冲突、最低 SDK、APK 结构异常、反分析打包或设备环境不兼容导致。",
                severity=severity,
                confidence=0.86,
                category="dynamic_analysis",
                rule_id="dynamic.adb_install_failed",
                rule_version="2026.06.25",
                source="dynamic_adb",
                location=FindingLocation(path="adb install"),
                evidence=[evidence_id],
                recommendation="保留安装错误原文，结合静态的签名/结构异常检查；如是 UPDATE_INCOMPATIBLE，需在隔离模拟器手动确认是否允许卸载重装。",
                tags=["dynamic", "adb", "install"],
            ))

        if install_success and not launched:
            evidence_id = f"evidence.dynamic.launch.{ctx.scan_id}"
            launch_text = "\n".join(
                part for part in (
                    data.get("launch", {}).get("stdout", ""),
                    data.get("launch", {}).get("stderr", ""),
                    data.get("launch", {}).get("reason", ""),
                )
                if part
            )
            evidence.append(Evidence(
                evidence_id=evidence_id,
                type="adb_launch",
                source_file="adb monkey",
                extractor=self.__class__.__name__,
                snippet=launch_text,
                matched_pattern="launch_failed",
                confidence=0.75,
                context="adb 启动结果",
            ))
            findings.append(Finding(
                finding_id=f"dynamic.launch_failed.{ctx.scan_id}",
                title="动态启动失败或未注入 Launcher 事件",
                description="样本安装后未能通过 monkey 启动 Launcher 入口，可能缺少可启动组件、入口被保护、需要指定 Activity 或启动后立即退出。",
                severity="medium",
                confidence=0.75,
                category="dynamic_analysis",
                rule_id="dynamic.launch_failed",
                rule_version="2026.06.25",
                source="dynamic_adb",
                location=FindingLocation(path=package_name),
                evidence=[evidence_id],
                recommendation="结合 Manifest 的 launch activity、logcat 和 dumpsys activity top 复核真实入口。",
                tags=["dynamic", "adb", "launch"],
            ))

        suspicious_lines = log_signals.get("suspicious_lines", [])
        if suspicious_lines:
            evidence_id = f"evidence.dynamic.logcat.{ctx.scan_id}"
            evidence.append(Evidence(
                evidence_id=evidence_id,
                type="dynamic_logcat",
                source_file="attachments/dynamic-logcat.txt",
                extractor=self.__class__.__name__,
                snippet="\n".join(suspicious_lines[:20]),
                matched_pattern="runtime_suspicious_log",
                confidence=0.7,
                context="logcat 运行时关注行",
            ))
            findings.append(Finding(
                finding_id=f"dynamic.suspicious_logcat.{ctx.scan_id}",
                title="logcat 出现崩溃、反分析或 Hook 相关运行时线索",
                description=f"动态日志中出现 {len(suspicious_lines)} 条关注行，包含崩溃、反分析、Hook、签名校验或环境识别相关关键词。",
                severity="medium",
                confidence=0.7,
                category="dynamic_analysis",
                rule_id="dynamic.logcat_suspicious",
                rule_version="2026.06.25",
                source="dynamic_adb",
                location=FindingLocation(file="attachments/dynamic-logcat.txt", path="logcat"),
                evidence=[evidence_id],
                recommendation="优先查看 dynamic-logcat.txt 的上下文，结合静态加固/反分析维度判断是否需要深度动态手段。",
                tags=["dynamic", "logcat", "anti-analysis"],
            ))

        for index, url in enumerate(log_signals.get("cleartext_urls", [])[:30], start=1):
            iocs.append(IOC(
                ioc_id=f"ioc.dynamic.http.{ctx.scan_id}.{index}",
                type="url",
                value=url,
                category="dynamic_http",
                source="logcat",
                confidence=0.72,
                extra={"protocol": "http"},
            ))

        for index, host in enumerate(log_signals.get("hosts", [])[:30], start=1):
            iocs.append(IOC(
                ioc_id=f"ioc.dynamic.host.{ctx.scan_id}.{index}",
                type="domain",
                value=host,
                category="dynamic_logcat",
                source="logcat",
                confidence=0.62,
            ))

        return findings, evidence, iocs

    @staticmethod
    def _summary(data: dict[str, Any], *, install_success: bool, launched: bool) -> str:
        device = data.get("selected_device") or "无设备"
        running = data.get("process", {}).get("running")
        log_count = data.get("logcat", {}).get("suspicious_count", 0)
        return (
            f"设备 {device} · 安装 {'成功' if install_success else '失败'} · "
            f"启动 {'成功' if launched else '未成功'} · 进程 {'运行' if running else '未运行'} · "
            f"logcat 关注 {log_count} 条"
        )

    @staticmethod
    def _shell_quote(value: str) -> str:
        return "'" + value.replace("'", "'\\''") + "'"
