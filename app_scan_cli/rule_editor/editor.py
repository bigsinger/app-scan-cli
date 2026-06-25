from __future__ import annotations

from importlib import resources
from pathlib import Path
import shutil


def write_sdk_rule_editor(output_path: str | Path) -> Path:
    """Write the standalone SDK rule editor HTML to output_path."""
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    template = resources.files("app_scan_cli.rule_editor.templates").joinpath("sdk-rule-editor.html")
    with resources.as_file(template) as source:
        shutil.copyfile(source, output)
    return output
