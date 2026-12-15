"""Value-free inventory of OBS and plugin configuration shapes.

This module deliberately uses only the Python standard library. It reads files but never
returns scalar contents; callers can safely write the returned JSON report for review.
"""

from __future__ import annotations

import configparser
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

_PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ][A-Z0-9 -]*)-----")
_EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}(?!\w)")
_GUID_RE = re.compile(r"\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b", re.I)
_WINDOWS_USER_RE = re.compile(r"(?i)([\\/]Users[\\/])[^\\/]+")
_LINUX_USER_RE = re.compile(r"(?i)([\\/]home[\\/])[^\\/]+")
_USB_DEVICE_RE = re.compile(
    r"\\\\\?\\usb#vid_(?P<vendor>[0-9a-f]{4})&pid_(?P<product>[0-9a-f]{4})"
    r"(?:&mi_(?P<interface>[0-9a-f]{2}))?#(?P<instance>[^#\\\s]+)"
    r"(?P<tail>#\{[0-9a-f-]{36}\}\\global)",
    re.I,
)
_USB_SERIAL_RE = re.compile(
    r"USB\\VID_(?P<vendor>[0-9A-F]{4})&PID_(?P<product>[0-9A-F]{4})"
    r"(?:&MI_(?P<interface>[0-9A-F]{2}))?\\"
    r"(?P<instance>[^\\\s]+)",
    re.I,
)
_PNP_RE = re.compile(r"@device:(?:pnp|sw):[^\s\"']+", re.I)
_DISPLAY_RE = re.compile(r"\\\\\?\\DISPLAY#[^\s\"']+", re.I)
_MAX_INSPECT_BYTES = 16 * 1024 * 1024
_WINDOWS_USB_ID_RE = re.compile(
    r"^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})(?:&MI_([0-9A-F]{2}))?\\([^\\]+)$",
    re.I,
)
_POWERSHELL_CAMERA_QUERY = (
    "$ErrorActionPreference='Stop'; "
    "Get-CimInstance Win32_PnPEntity | "
    "Where-Object { $_.Present -and $_.PNPClass -in @('Camera','Image') "
    "-and $_.PNPDeviceID -match '^USB\\\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}' } | "
    "Select-Object PNPDeviceID,Name,Manufacturer,PNPClass | ConvertTo-Json -Compress"
)


def _fingerprint(value: str) -> str:
    """Return a stable, non-reversible identifier for a device instance."""
    return hashlib.sha256(value.casefold().encode("utf-8")).hexdigest()[:16]


def _usb_id(vendor: str, product: str, interface: str | None = None) -> dict[str, str]:
    result = {"vendor_id": vendor.upper(), "product_id": product.upper()}
    if interface is not None:
        result["interface"] = f"MI_{interface.upper()}"
    return result


def _inventory_result(
    execution_environment: str,
    host_os: str,
    status: str,
    devices: list[dict[str, Any]],
    reason: str | None = None,
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "execution_environment": execution_environment,
        "host_os": host_os,
        "status": status,
        "devices": devices,
    }
    if reason is not None:
        report["reason"] = reason
    return report


def _mark_usb_twins(devices: list[dict[str, Any]], identities: list[tuple[str, str]]) -> None:
    """Mark same-model cameras whose hidden instance values differ."""
    groups: dict[str, list[int]] = {}
    for index, (model, _instance) in enumerate(identities):
        groups.setdefault(model, []).append(index)
    for indices in groups.values():
        if len(indices) > 1 and len({identities[index][1] for index in indices}) > 1:
            for index in indices:
                devices[index]["differs_only_by_instance_or_serial"] = True


def _windows_usb_inventory(
    execution_environment: str,
    powershell_path: str | None,
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> dict[str, Any]:
    if not powershell_path:
        return _inventory_result(
            execution_environment, "windows", "unavailable", [], "powershell_unavailable"
        )
    try:
        result = runner(
            [
                powershell_path,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _POWERSHELL_CAMERA_QUERY,
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if result.returncode != 0:
            raise ValueError
        raw_ids = json.loads(result.stdout or "[]")
    except OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError:
        return _inventory_result(
            execution_environment, "windows", "unavailable", [], "windows_pnp_query_failed"
        )
    if raw_ids is None:
        raw_ids = []
    elif isinstance(raw_ids, (str, dict)):
        raw_ids = [raw_ids]
    if not isinstance(raw_ids, list):
        return _inventory_result(
            execution_environment, "windows", "unavailable", [], "windows_pnp_query_failed"
        )
    devices: list[dict[str, Any]] = []
    identities: list[tuple[str, str]] = []
    for record in raw_ids:
        raw_id = record.get("PNPDeviceID") if isinstance(record, dict) else record
        if not isinstance(raw_id, str):
            continue
        match = _WINDOWS_USB_ID_RE.fullmatch(raw_id)
        if match is None:
            continue
        vendor, product, interface, instance = match.groups()
        model = f"{vendor.upper()}:{product.upper()}:{interface or ''}"
        identities.append((model, instance))
        device: dict[str, Any] = {
            "usb_id": _usb_id(vendor, product, interface),
            "instance": {"length": len(instance), "character_class": character_classes(instance)},
            "instance_fingerprint": _fingerprint(instance),
            "device_fingerprint": _fingerprint(f"{model}:{instance}"),
        }
        if isinstance(record, dict):
            metadata_fields = (("Name", "device_name"), ("Manufacturer", "manufacturer"))
            for source_key, target_key in metadata_fields:
                value = record.get(source_key)
                if isinstance(value, str) and value.strip():
                    device[target_key] = value.strip()
        devices.append(device)
    _mark_usb_twins(devices, identities)
    return _inventory_result(
        execution_environment, "windows", "ok" if devices else "no_devices", devices
    )


def _linux_usb_inventory(sysfs_root: Path, execution_environment: str) -> dict[str, Any]:
    video_root = sysfs_root / "class" / "video4linux"
    try:
        video_nodes = sorted(video_root.glob("video*"))
    except OSError:
        video_nodes = []
    if not video_root.is_dir():
        return _inventory_result(
            execution_environment, "linux", "unavailable", [], "video4linux_sysfs_unavailable"
        )
    devices: list[dict[str, Any]] = []
    identities: list[tuple[str, str]] = []
    seen: set[Path] = set()
    for node in video_nodes:
        try:
            current = (node / "device").resolve(strict=True)
            usb_device: Path | None = None
            for candidate in (current, *current.parents):
                if (candidate / "idVendor").is_file() and (candidate / "idProduct").is_file():
                    usb_device = candidate
                    break
            if usb_device is None or usb_device in seen:
                continue
            vendor = (usb_device / "idVendor").read_text(encoding="ascii").strip()
            product = (usb_device / "idProduct").read_text(encoding="ascii").strip()
            if not re.fullmatch(r"[0-9a-fA-F]{4}", vendor) or not re.fullmatch(
                r"[0-9a-fA-F]{4}", product
            ):
                continue
            serial_path = usb_device / "serial"
            serial = (
                serial_path.read_text(encoding="utf-8", errors="replace").strip()
                if serial_path.exists()
                else ""
            )
            manufacturer_path = usb_device / "manufacturer"
            product_path = usb_device / "product"
            manufacturer = (
                manufacturer_path.read_text(encoding="utf-8", errors="replace").strip()
                if manufacturer_path.exists()
                else ""
            )
            device_name = (
                product_path.read_text(encoding="utf-8", errors="replace").strip()
                if product_path.exists()
                else ""
            )
        except OSError:
            continue
        seen.add(usb_device)
        instance_identity = serial or str(usb_device)
        model = f"{vendor.lower()}:{product.lower()}"
        identities.append((model, instance_identity))
        match = re.fullmatch(r"video(\d+)", node.name)
        device = {
            "usb_id": _usb_id(vendor, product),
            "device_node": f"/dev/video<{match.group(1)}>" if match else "/dev/video<N>",
            "serial": {"length": len(serial), "character_class": character_classes(serial)},
            "instance_fingerprint": _fingerprint(instance_identity),
            "device_fingerprint": _fingerprint(f"{model}:{instance_identity}"),
        }
        if device_name:
            device["device_name"] = device_name
        if manufacturer:
            device["manufacturer"] = manufacturer
        devices.append(device)
    _mark_usb_twins(devices, identities)
    return _inventory_result(
        execution_environment, "linux", "ok" if devices else "no_devices", devices
    )


def capture_usb_inventory(  # noqa: PLR0913 -- injection points keep OS queries testable without hardware
    platform: str | None = None,
    *,
    sysfs_root: str | Path = "/sys",
    environ: Mapping[str, str] | None = None,
    is_wsl: bool | None = None,
    powershell_path: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, Any]:
    """Capture camera USB IDs and reported names while keeping instance IDs private."""
    current_platform = (platform or sys.platform).lower()
    environment = os.environ if environ is None else environ
    windows = current_platform.startswith("win")
    linux = current_platform.startswith("linux")
    if is_wsl is None:
        is_wsl = linux and bool(
            environment.get("WSL_INTEROP") or environment.get("WSL_DISTRO_NAME")
        )
    run = subprocess.run if runner is None else runner
    if windows:
        selected_powershell = (
            powershell_path or shutil.which("powershell.exe") or shutil.which("powershell")
        )
        return _windows_usb_inventory("native", selected_powershell, run)
    if linux and is_wsl:
        selected_powershell = powershell_path or shutil.which("powershell.exe")
        if selected_powershell:
            return _windows_usb_inventory("wsl", selected_powershell, run)
        return _inventory_result(
            "wsl", "windows", "unavailable", [], "windows_host_query_unavailable"
        )
    if linux:
        return _linux_usb_inventory(Path(sysfs_root), "native")
    return _inventory_result("native", "unknown", "unavailable", [], "unsupported_platform")


class _CasePreservingConfigParser(configparser.ConfigParser):
    def optionxform(self, optionstr: str) -> str:
        return optionstr


def character_classes(value: str) -> list[str]:
    """Return character categories present without returning the characters."""
    classes: set[str] = set()
    for character in value:
        if character.isalpha():
            classes.add("letters")
        elif character.isdigit():
            classes.add("digits")
        elif character.isspace():
            classes.add("whitespace")
        elif character.isprintable():
            classes.add("punctuation")
        else:
            classes.add("other")
    order = ("letters", "digits", "whitespace", "punctuation", "other")
    return [category for category in order if category in classes]


def _value_type(value: Any) -> str:
    return {
        type(None): "null",
        bool: "boolean",
        str: "string",
        int: "number",
        float: "number",
        list: "array",
        dict: "object",
    }.get(type(value), "unknown")


def _url_shape(value: str) -> dict[str, Any] | None:
    candidate = value.strip().strip("\"'")
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        if not hostname or not (parsed.scheme or candidate.startswith("//")):
            return None
        port = parsed.port
    except ValueError:
        return None
    return {
        "scheme": parsed.scheme or None,
        "host": hostname,
        "port": port,
        "path_segments": [
            {"length": len(part), "character_class": character_classes(part)}
            for part in parsed.path.split("/")
        ],
        "parameter_names": sorted(
            {name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)}
        ),
    }


def _flags(value: str) -> list[str]:
    flags: list[str] = []
    if _EMAIL_RE.search(value):
        flags.append("email")
    if _GUID_RE.search(value):
        flags.append("guid")
    if re.search(r"(?i)(?:[A-Z]:\\|/(?:home|Users)/|\\\\[^\\]+\\)", value):
        flags.append("path")
    if _USB_DEVICE_RE.search(value) or _USB_SERIAL_RE.search(value) or _PNP_RE.search(value):
        flags.append("device_path")
    if "-----BEGIN " in value:
        flags.append("pem_block")
    if _url_shape(value) is not None:
        flags.append("url")
    return flags


def describe_scalar(path: str, value: Any, source_text: str | None = None) -> dict[str, Any]:
    """Describe a scalar's shape and optional URL structure, never its contents."""
    kind = _value_type(value)
    rendered = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    result: dict[str, Any] = {
        "path": path,
        "type": kind,
        "length": len(rendered),
        "character_class": character_classes(rendered),
        "flags": _flags(source_text if source_text is not None else rendered),
    }
    url = _url_shape(source_text if source_text is not None else rendered)
    if url is not None:
        result["url"] = url
    return result


def _flatten_json(value: Any, prefix: str = "") -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(child, dict | list):
                records.extend(_flatten_json(child, child_path))
            else:
                records.append(describe_scalar(child_path, child))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            child_path = f"{prefix}[{index}]"
            if isinstance(child, dict | list):
                records.extend(_flatten_json(child, child_path))
            else:
                records.append(describe_scalar(child_path, child))
    return records


def _yaml_scalar(raw: str) -> tuple[str, str, int, list[str]]:
    value = raw.strip()
    kind = "string"
    if value in {"", "|", ">", "|-", ">-", "|+", ">+"}:
        value = ""
    elif value.startswith(("'", '"')):
        value = value[1:-1] if len(value) > 1 and value[-1] == value[0] else value[1:]
    elif value.lower() in {"null", "~"}:
        kind = "null"
    elif value.lower() in {"true", "false"}:
        kind = "boolean"
    elif re.fullmatch(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?", value):
        kind = "number"
    elif value.startswith("["):
        kind = "array"
    elif value.startswith("{"):
        kind = "object"
    return kind, value, len(value), character_classes(value)


def _yaml_fields(text: str) -> list[dict[str, Any]]:
    fields: list[dict[str, Any]] = []
    parents: list[tuple[int, str]] = []
    list_items: dict[int, int] = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#") or line.lstrip().startswith("---"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line.strip()
        if content.startswith("- "):
            list_items[indent] = list_items.get(indent, 0) + 1
            parent_path = ".".join(name for depth, name in parents if depth < indent)
            path = f"{parent_path}[{list_items[indent] - 1}]"
            content = content[2:].strip()
            match = re.match(r"([^:#][^:]*):(?:\s*(.*))?$", content)
            if match:
                key, raw = match.group(1).strip(), match.group(2) or ""
                path = f"{path}.{key}"
                if not raw:
                    parents = [(d, n) for d, n in parents if d < indent]
                    parents.append((indent, path))
                    continue
            else:
                raw = content
        else:
            match = re.match(r"([^:#][^:]*):(?:\s*(.*))?$", content)
            if not match:
                continue
            key, raw = match.group(1).strip(), match.group(2) or ""
            parents = [(depth, name) for depth, name in parents if depth < indent]
            parent = ".".join(name for _, name in parents)
            path = f"{parent}.{key}" if parent else key
            if not raw:
                parents.append((indent, key))
                continue
        kind, _, length, classes = _yaml_scalar(raw)
        flags = _flags(raw)
        record: dict[str, Any] = {
            "path": path,
            "type": kind,
            "length": length,
            "character_class": classes,
            "flags": flags,
        }
        url = _url_shape(raw)
        if url is not None:
            record["url"] = url
        fields.append(record)
    return fields


def _ini_fields(text: str) -> list[dict[str, Any]]:
    parser = _CasePreservingConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    fields: list[dict[str, Any]] = []
    for section in parser.sections():
        for key, value in parser.items(section):
            fields.append(describe_scalar(f"{section}.{key}", value))
    return fields


def _device_records(text: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    comparison_groups: list[tuple[str, int]] = []
    patterns = (
        (_USB_DEVICE_RE, "dshow_usb"),
        (_USB_SERIAL_RE, "usb_serial"),
    )
    for pattern, kind in patterns:
        for match in pattern.finditer(text):
            instance = match.group("instance")
            vendor = match.group("vendor")
            product = match.group("product")
            interface = match.group("interface")
            model = f"{vendor.upper()}:{product.upper()}:{interface or ''}"
            signature = match.group(0)[: match.start("instance") - match.start()] + "<instance>"
            signature += match.group(0)[match.end("instance") - match.start() :]
            record: dict[str, Any] = {
                "kind": kind,
                "template": (
                    "\\\\?\\usb#vid_HHHH&pid_HHHH#<instance>{GUID}\\global"
                    if kind == "dshow_usb"
                    else "USB\\VID_HHHH&PID_HHHH\\<instance>"
                ),
                "instance": {
                    "length": len(instance),
                    "character_class": character_classes(instance),
                },
                "usb_id": _usb_id(vendor, product, interface),
                "instance_fingerprint": _fingerprint(instance),
                "device_fingerprint": _fingerprint(f"{model}:{instance}"),
                "differs_only_by_instance_or_serial": False,
            }
            records.append(record)
            comparison_groups.append((signature.casefold(), len(records) - 1))
    for pattern, kind, template in (
        (_PNP_RE, "pnp_moniker", "@device:<pnp-or-sw>:<moniker>"),
        (_DISPLAY_RE, "display_id", "\\\\?\\DISPLAY#<monitor-id>"),
    ):
        for match in pattern.finditer(text):
            records.append(
                {
                    "kind": kind,
                    "template": template,
                    "length": len(match.group(0)),
                    "character_class": character_classes(match.group(0)),
                    "differs_only_by_instance_or_serial": False,
                }
            )
    groups: dict[str, list[int]] = {}
    for signature, index in comparison_groups:
        groups.setdefault(signature, []).append(index)
    for indices in groups.values():
        if len(indices) > 1:
            for index in indices:
                records[index]["differs_only_by_instance_or_serial"] = True
    return records


def _safe_path(value: str) -> str:
    safe = _WINDOWS_USER_RE.sub(r"\1<user>", value)
    safe = _LINUX_USER_RE.sub(r"\1<user>", safe)
    return safe


def _safe_root(root: Path) -> str:
    normalized = _safe_path(str(root))
    parts = re.split(r"[\\/]", normalized.rstrip("\\/"))
    for index, part in enumerate(parts[:-1]):
        if part.lower() in {"home", "users"}:
            suffix = "/".join(parts[index + 2 :])
            return "<user-home>" + (f"/{suffix}" if suffix else "")
    return "<root>"


def _sqlite_schema(path: Path) -> list[dict[str, Any]]:
    uri = f"{path.resolve().as_uri()}?mode=ro&immutable=1"
    connection: sqlite3.Connection | None = None
    try:
        connection = sqlite3.connect(uri, uri=True)
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
        ).fetchall()
        return [
            {
                "table": table_name,
                "columns": [
                    row[1]
                    for row in connection.execute(
                        f'PRAGMA table_info("{table_name.replace(chr(34), chr(34) * 2)}")'
                    )
                ],
            }
            for (table_name,) in tables
        ]
    except sqlite3.Error:
        return []
    finally:
        if connection is not None:
            connection.close()


def _classify(data: bytes, suffix: str) -> tuple[str, str | None]:
    if data.startswith(b"SQLite format 3\x00"):
        detected_type, text = "sqlite", None
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            detected_type, text = "binary", None
        else:
            detected_type = "text"
            if _PEM_RE.search(text):
                detected_type = "pem"
            elif suffix == ".json":
                try:
                    json.loads(text)
                    detected_type = "json"
                except json.JSONDecodeError:
                    pass
            elif suffix in {".ini", ".conf"}:
                detected_type = "ini"
            elif suffix in {".yaml", ".yml"}:
                detected_type = "yaml"
    return detected_type, text


def _walk_files(root: Path) -> list[Path]:
    result: list[Path] = []
    for current, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirs[:] = sorted(
            name
            for name in dirs
            if not (current_path / name).is_symlink()
            and not stat.S_ISLNK((current_path / name).lstat().st_mode)
        )
        for name in sorted(files):
            candidate = current_path / name
            try:
                if stat.S_ISREG(candidate.lstat().st_mode):
                    result.append(candidate)
            except OSError:
                continue
    return result


def capture_tree(root: str | Path) -> dict[str, Any]:
    """Return a value-free shape inventory for regular files beneath ``root``."""
    base = Path(root).expanduser()
    if base.is_symlink() or not base.is_dir():
        raise ValueError("capture root must be an existing, non-symlink directory")
    entries: list[dict[str, Any]] = []
    for path in _walk_files(base):
        try:
            info = path.stat(follow_symlinks=False)
            with path.open("rb") as source:
                data = source.read(_MAX_INSPECT_BYTES + 1)
        except OSError:
            continue
        relative = path.relative_to(base).as_posix()
        if len(data) > _MAX_INSPECT_BYTES:
            detected_type = "sqlite" if data.startswith(b"SQLite format 3\x00") else "oversized"
            text = None
        else:
            detected_type, text = _classify(data, path.suffix.lower())
        entry: dict[str, Any] = {
            "path": _safe_path(relative),
            "size_bytes": info.st_size,
            "modified_utc": dt.datetime.fromtimestamp(info.st_mtime, tz=dt.UTC).isoformat(),
            "detected_type": detected_type,
        }
        if detected_type == "sqlite":
            entry["sqlite_schema"] = _sqlite_schema(path)
        elif detected_type == "pem" and text is not None:
            entry["pem_block_types"] = sorted(set(_PEM_RE.findall(text)))
            entry["device_ids"] = _device_records(text)
        elif text is not None:
            if detected_type == "json":
                try:
                    entry["fields"] = _flatten_json(json.loads(text))
                except json.JSONDecodeError:
                    entry["fields"] = []
            elif detected_type == "ini":
                entry["fields"] = _ini_fields(text)
            elif detected_type == "yaml":
                entry["fields"] = _yaml_fields(text)
            entry["device_ids"] = _device_records(text)
        entries.append(entry)
    return {"root": _safe_root(base), "files": entries}
