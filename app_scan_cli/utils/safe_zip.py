from pathlib import Path
import zipfile, tarfile


def safe_extract(zip_path: str | Path, dest_dir: str | Path):
    """Extract zip safely, preventing path traversal (Zip Slip)."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(str(zip_path), "r") as z:
        for info in z.infolist():
            target = dest_dir / info.filename
            target = target.resolve()
            if not str(target).startswith(str(dest_dir.resolve())):
                raise SecurityError(f"Zip slip detected: {info.filename}")
            z.extract(info, str(dest_dir))


class SecurityError(Exception):
    pass
