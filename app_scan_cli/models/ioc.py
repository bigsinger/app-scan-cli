from __future__ import annotations
from dataclasses import dataclass, field


@dataclass
class IOC:
    """Indicator of Compromise."""
    ioc_id: str
    type: str = ""               # domain / ip / url / file / class / so / string
    value: str = ""
    category: str = ""           # script_update / c2 / debug / sdk / etc
    source: str = ""             # dex_string / manifest / file / so / dynamic
    first_seen_in: str = ""
    profile_tags: list[str] = field(default_factory=list)
    confidence: float = 0.5
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}
