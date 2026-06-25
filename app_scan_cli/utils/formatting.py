from __future__ import annotations


def format_size_bytes(value: int | float | str | None) -> str:
    """Format byte sizes for report display.

    Rule:
    - < 1 KB: B
    - < 1 MB: KB
    - < 1 GB: MB
    - >= 1 GB: GB
    """
    try:
        size = float(value or 0)
    except (TypeError, ValueError):
        size = 0.0

    if size < 1024:
        return f"{int(size)} B"
    if size < 1024**2:
        return f"{_compact(size / 1024)} KB"
    if size < 1024**3:
        return f"{_compact(size / 1024**2)} MB"
    return f"{_compact(size / 1024**3)} GB"


def _compact(value: float) -> str:
    text = f"{value:.1f}"
    return text[:-2] if text.endswith(".0") else text
