from __future__ import annotations
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET


class ManifestParser:
    """Parse AndroidManifest.xml — both binary AXML and text XML."""

    # Android namespaces
    NS_ANDROID = "http://schemas.android.com/apk/res/android"
    NS_TOOLS = "http://schemas.android.com/tools"

    def __init__(self):
        self.raw_xml: str | None = None
        self.tree: ET.ElementTree | None = None
        self.root: ET.Element | None = None

    def parse_text(self, xml_text: str):
        """Parse from plain XML text (converted from AXML)."""
        self.raw_xml = xml_text
        # Register namespace for friendly output
        ET.register_namespace("android", self.NS_ANDROID)
        ET.register_namespace("tools", self.NS_TOOLS)
        self.tree = ET.ElementTree(ET.fromstring(xml_text))
        self.root = self.tree.getroot()

    def parse_file(self, path: str | Path):
        """Parse from a text XML file on disk."""
        ET.register_namespace("android", self.NS_ANDROID)
        ET.register_namespace("tools", self.NS_TOOLS)
        self.tree = ET.parse(str(path))
        self.root = self.tree.getroot()

    # ---- Extractor helpers ----

    def _attr(self, elem: ET.Element | None, name: str, default: str = "") -> str:
        """Get an android:XXX attribute from an element."""
        if elem is None:
            return default
        val = elem.get(f"{{{self.NS_ANDROID}}}{name}")
        return val if val is not None else default

    def get_text(self, path: str) -> str:
        """Get inner text of an element."""
        elem = self.root.find(path) if self.root is not None else None
        return elem.text if elem is not None else ""

    # ---- Structured data ----

    def get_basic_info(self) -> dict[str, Any]:
        """Package, version, app name, etc."""
        if self.root is None:
            return {}
        app = self.root.find("application")
        return {
            "package_name": self.root.get("package", ""),
            "version_code": self._attr(self.root, "versionCode"),
            "version_name": self._attr(self.root, "versionName"),
            "app_name": self._attr(app, "label") or self._attr(app, "name"),
            "app_icon": self._attr(app, "icon"),
            "application_class": self._attr(app, "name"),
            "allow_backup": self._attr(app, "allowBackup", "false"),
            "debuggable": self._attr(app, "debuggable", "false"),
            "uses_cleartext_traffic": self._attr(app, "usesCleartextTraffic", "false"),
            "network_security_config": self._attr(app, "networkSecurityConfig"),
        }

    def get_sdk_info(self) -> dict[str, Any]:
        """minSdk, targetSdk, compileSdk."""
        if self.root is None:
            return {}
        sdk = self.root.find("uses-sdk")
        return {
            "min_sdk": self._attr(sdk, "minSdkVersion"),
            "target_sdk": self._attr(sdk, "targetSdkVersion"),
            "compile_sdk": sdk.get(f"{{{self.NS_ANDROID}}}compileSdkVersion", "") if sdk is not None else "",
        }

    def get_permissions(self) -> list[dict[str, Any]]:
        """All <uses-permission> entries."""
        perms = []
        for elem in (
            self.root.findall("uses-permission")
            if self.root is not None
            else []
        ):
            name = self._attr(elem, "name")
            max_sdk = self._attr(elem, "maxSdkVersion")
            perms.append({"name": name, "max_sdk": max_sdk})
        return perms

    def get_components(self) -> dict[str, Any]:
        """Activity, Service, Receiver, Provider lists."""
        comps = {"activities": [], "services": [], "receivers": [], "providers": []}
        if self.root is None:
            return comps
        app = self.root.find("application")
        if app is None:
            return comps

        for elem in app.findall("activity"):
            comps["activities"].append({
                "name": self._attr(elem, "name"),
                "exported": self._attr(elem, "exported"),
                "intent_filters": self._parse_intent_filters(elem),
            })
        for elem in app.findall("service"):
            comps["services"].append({
                "name": self._attr(elem, "name"),
                "exported": self._attr(elem, "exported"),
                "intent_filters": self._parse_intent_filters(elem),
            })
        for elem in app.findall("receiver"):
            comps["receivers"].append({
                "name": self._attr(elem, "name"),
                "exported": self._attr(elem, "exported"),
                "intent_filters": self._parse_intent_filters(elem),
            })
        for elem in app.findall("provider"):
            comps["providers"].append({
                "name": self._attr(elem, "name"),
                "exported": self._attr(elem, "exported"),
                "authorities": self._attr(elem, "authorities"),
            })
        return comps

    def get_meta_data(self) -> list[dict[str, Any]]:
        """All <meta-data> entries."""
        metas = []
        if self.root is None:
            return metas
        app = self.root.find("application")
        if app is None:
            return metas
        for elem in app.findall("meta-data"):
            metas.append({
                "name": self._attr(elem, "name"),
                "value": self._attr(elem, "value"),
                "resource": self._attr(elem, "resource"),
            })
        return metas

    def get_features(self) -> list[str]:
        """<uses-feature> names."""
        return [
            self._attr(e, "name")
            for e in (
                self.root.findall("uses-feature")
                if self.root is not None
                else []
            )
        ]

    def get_launch_activity(self) -> str:
        """Find the LAUNCHER activity."""
        if self.root is None:
            return ""
        app = self.root.find("application")
        if app is None:
            return ""
        for act in app.findall("activity"):
            for intent in act.findall("intent-filter"):
                actions = [a.get(f"{{{self.NS_ANDROID}}}name", "") for a in intent.findall("action")]
                cats = [c.get(f"{{{self.NS_ANDROID}}}name", "") for c in intent.findall("category")]
                if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
                    return self._attr(act, "name")
        return ""

    def _parse_intent_filters(self, elem: ET.Element) -> list[dict]:
        filters = []
        for intent in elem.findall("intent-filter"):
            actions = [a.get(f"{{{self.NS_ANDROID}}}name", "") for a in intent.findall("action")]
            cats = [c.get(f"{{{self.NS_ANDROID}}}name", "") for c in intent.findall("category")]
            datas = []
            for d in intent.findall("data"):
                datas.append({
                    "scheme": d.get(f"{{{self.NS_ANDROID}}}scheme", ""),
                    "host": d.get(f"{{{self.NS_ANDROID}}}host", ""),
                    "path": d.get(f"{{{self.NS_ANDROID}}}path", ""),
                })
            filters.append({"actions": actions, "categories": cats, "data": datas})
        return filters
