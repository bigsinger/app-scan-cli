from __future__ import annotations
from pathlib import Path
import shutil
import uuid
from datetime import datetime, timezone


def _discover_project_root() -> Path:
    """Use the source checkout root, or the caller's cwd for an installed wheel."""
    source_root = Path(__file__).resolve().parent.parent.parent
    if (source_root / "pyproject.toml").exists():
        return source_root
    return Path.cwd().resolve()


_PROJECT_ROOT = _discover_project_root()


class Workspace:
    """Manage scan data under project-relative directories.
    
    Data directory: <project_root>/data/    (cache, runtime config, logs)
    Rules directory: <project_root>/rules/  (built-in rule JSON and DB assets)
    Reports directory: <project_root>/reports/  (scan results)
    """

    def __init__(self, home_dir: str | Path | None = None):
        """home_dir is deprecated — kept for backward compat.
        Now uses project-relative paths by default."""
        if home_dir:
            self.data_dir = Path(home_dir)
            self.reports_dir = self.data_dir / "reports"
        else:
            self.data_dir = _PROJECT_ROOT / "data"
            self.reports_dir = _PROJECT_ROOT / "reports"
        self._ensure_dirs()

    def _ensure_dirs(self):
        for d in ["cache", "cache/temp", "cache/rules", "config", "logs"]:
            (self.data_dir / d).mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def create_workspace(self) -> Path:
        """Create a unique workspace for a scan."""
        ws_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
        ws_dir = self.data_dir / "cache/temp" / ws_id
        ws_dir.mkdir(parents=True, exist_ok=True)
        subdirs = ["unpack", "evidence", "raw"]
        for sd in subdirs:
            (ws_dir / sd).mkdir(exist_ok=True)
        return ws_dir

    def clean_workspace(self, ws_dir: Path):
        """Remove a workspace."""
        if ws_dir.exists():
            shutil.rmtree(str(ws_dir))

    def get_db_path(self) -> Path:
        if self.data_dir == _PROJECT_ROOT / "data":
            from app_scan_cli.core.rule_assets import get_rules_database_path

            return get_rules_database_path()
        db_path = self.data_dir / "db" / "app-scan-cli.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        return db_path

    def get_config_path(self) -> Path:
        return self.data_dir / "config.yaml"

    def get_package_whitelist_path(self) -> Path:
        return self.data_dir / "config" / "package-whitelist.txt"

    def get_cache_dir(self) -> Path:
        return self.data_dir / "cache"

    def get_rules_cache_dir(self) -> Path:
        d = self.data_dir / "cache/rules"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def get_reports_dir(self) -> Path:
        return self.reports_dir

    def get_tools_dir(self) -> Path:
        """Return the project-level managed tools directory."""
        tools_dir = _PROJECT_ROOT / "tools"
        tools_dir.mkdir(parents=True, exist_ok=True)
        return tools_dir

    @staticmethod
    def project_root() -> Path:
        return _PROJECT_ROOT
