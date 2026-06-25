from __future__ import annotations
from html import escape
from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape

from app_scan_cli.utils.formatting import format_size_bytes


class HTMLRenderer:
    """Render ScanReport to HTML with relative links to report attachments."""

    def __init__(self, template_dir: str | Path | None = None):
        if template_dir:
            self.template_dir = Path(template_dir)
        else:
            self.template_dir = Path(__file__).parent / "templates"
        self.env = Environment(
            loader=FileSystemLoader(str(self.template_dir)),
            autoescape=select_autoescape(["html", "xml"]),
        )
        self.env.filters["format_size"] = format_size_bytes

    def render(self, report: dict, output_path: str | Path) -> Path:
        """Render report dict to HTML using report.html.j2 template."""
        output_path = Path(output_path)
        output_path.mkdir(parents=True, exist_ok=True)

        try:
            template = self.env.get_template("report.html.j2")
            html = template.render(report=report)
        except Exception as e:
            # Fallback to basic template
            html = self._render_html_string(report)
            import logging
            logging.warning(f"Jinja2 template rendering failed: {e}, using fallback")

        file_path = output_path / "report.html"
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(html)
        return file_path

    def _render_html_string(self, report: dict) -> str:
        """Fallback basic HTML if Jinja2 template fails."""
        meta = report.get("meta", {})
        target = report.get("target", {})
        sections = report.get("sections", {})
        tool_version = escape(str(meta.get("tool_version", "unknown")))
        file_name = escape(str(target.get("file_name", "unknown")))
        scan_id = escape(str(meta.get("scan_id", "")))

        html = [
            "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='UTF-8'>",
            f"<title>app-scan-cli 报告 - {file_name}</title>",
            "<style>body{font-family:sans-serif;background:#0d1420;color:#e6edf7;padding:20px}",
            ".section{background:#162235;border:1px solid #2c405c;border-radius:8px;padding:16px;margin:12px 0}",
            "h2{color:#00d4aa;margin-bottom:12px}table{width:100%;border-collapse:collapse;font-size:13px}",
            "th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #2c405c}",
            "th{color:#8fa2bd;font-size:12px}</style></head><body>",
            f"<h1>🔍 app-scan-cli 侦察报告</h1>",
            f"<p>{file_name} · {scan_id}</p>",
        ]

        for sid, section in sections.items():
            html.append(f"<div class='section'>")
            html.append(f"<h2>{escape(str(section.get('section_name', sid)))}</h2>")
            html.append(f"<p>{escape(str(section.get('summary', '')))}</p>")

            data = section.get("data", {})
            if isinstance(data, dict):
                html.append("<table><tr><th>项目</th><th>值</th></tr>")
                for k, v in data.items():
                    if isinstance(v, (str, int, float, bool)):
                        html.append(
                            f"<tr><td>{escape(str(k))}</td><td>{escape(str(v))}</td></tr>"
                        )
                html.append("</table>")
            html.append("</div>")

        html.append("<footer style='margin-top:40px;color:#8fa2bd;font-size:12px;text-align:center'>")
        html.append(f"app-scan-cli v{tool_version}</footer></body></html>")
        return "\n".join(html)
