from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from tempesttrace.shape_capture import capture_tree, capture_usb_inventory, describe_scalar


def test_capture_reports_json_shapes_without_values_and_describes_urls() -> None:
    report = describe_scalar(
        "settings.api_key", "abc12345", "https://alerts.example/aB9c?token=xyz789"
    )

    assert report == {
        "path": "settings.api_key",
        "type": "string",
        "length": 8,
        "character_class": ["letters", "digits"],
        "flags": ["url"],
        "url": {
            "scheme": "https",
            "host": "alerts.example",
            "port": None,
            "path_segments": [
                {"length": 0, "character_class": []},
                {"length": 4, "character_class": ["letters", "digits"]},
            ],
            "parameter_names": ["token"],
        },
    }
    assert "abc12345" not in json.dumps(report)
    assert "xyz789" not in json.dumps(report)


def test_control_characters_and_malformed_url_report_only_shape() -> None:
    report = describe_scalar("plugin.value", "a \x00", "https://alerts.example:notaport")

    assert report["character_class"] == ["letters", "whitespace", "other"]
    assert report["flags"] == []
    assert "url" not in report


def test_capture_tree_summarizes_json_ini_yaml_sqlite_and_user_paths(tmp_path: Path) -> None:
    root = tmp_path / "Users" / "Rin" / "obs-studio"
    root.mkdir(parents=True)
    (root / "service.json").write_text(
        '{"settings":{"key":"secret1234","enabled":true},"source":"https://x.test/p?q=secret"}',
        encoding="utf-8",
    )
    (root / "global.ini").write_text("[WebSocket]\nServerPassword=secret1234\n", encoding="utf-8")
    (root / "plugin.yaml").write_text("account:\n  access_token: abcDEF123\n", encoding="utf-8")
    database = root / "plugin.db"
    connection = sqlite3.connect(database)
    try:
        connection.execute("CREATE TABLE accounts (token TEXT, email TEXT)")
    finally:
        connection.close()
    (root / "link.json").symlink_to(root / "service.json")

    report = capture_tree(root)
    serialized = json.dumps(report)

    assert "Rin" not in serialized
    assert "secret1234" not in serialized
    assert "abcDEF123" not in serialized
    assert "link.json" not in serialized
    assert {entry["detected_type"] for entry in report["files"]} >= {
        "json",
        "ini",
        "yaml",
        "sqlite",
    }
    json_file = next(entry for entry in report["files"] if entry["path"].endswith("service.json"))
    assert {field["path"] for field in json_file["fields"]} == {
        "settings.key",
        "settings.enabled",
        "source",
    }
    sqlite_file = next(entry for entry in report["files"] if entry["detected_type"] == "sqlite")
    assert sqlite_file["sqlite_schema"] == [{"table": "accounts", "columns": ["token", "email"]}]


def test_capture_marks_device_ids_that_only_differ_by_instance(tmp_path: Path) -> None:
    root = tmp_path / "capture"
    root.mkdir()
    (root / "devices.txt").write_text(
        "Camera: \\\\?\\usb#vid_1234&pid_abcd#INSTANCE_ONE#"
        "{11111111-2222-3333-4444-555555555555}\\global\n"
        "Camera: \\\\?\\usb#vid_1234&pid_abcd#INSTANCE_TWO#"
        "{11111111-2222-3333-4444-555555555555}\\global\n",
        encoding="utf-8",
    )

    report = capture_tree(root)
    serialized = json.dumps(report)

    assert "INSTANCE_ONE" not in serialized
    assert "INSTANCE_TWO" not in serialized
    devices = report["files"][0]["device_ids"]
    assert len(devices) == 2
    assert all(device["differs_only_by_instance_or_serial"] for device in devices)
    assert all(
        device["usb_id"] == {"vendor_id": "1234", "product_id": "ABCD"} for device in devices
    )
    assert len({device["instance_fingerprint"] for device in devices}) == 2


def test_device_ids_with_different_vid_or_pid_are_not_called_distinguishable_twins(
    tmp_path: Path,
) -> None:
    root = tmp_path / "capture"
    root.mkdir()
    (root / "devices.txt").write_text(
        "\\\\?\\usb#vid_1234&pid_abcd#INSTANCE_ONE#"
        "{11111111-2222-3333-4444-555555555555}\\global\n"
        "\\\\?\\usb#vid_5678&pid_ef01#INSTANCE_TWO#"
        "{11111111-2222-3333-4444-555555555555}\\global\n",
        encoding="utf-8",
    )

    devices = capture_tree(root)["files"][0]["device_ids"]

    assert len(devices) == 2
    assert all(not device["differs_only_by_instance_or_serial"] for device in devices)
    assert [device["usb_id"] for device in devices] == [
        {"vendor_id": "1234", "product_id": "ABCD"},
        {"vendor_id": "5678", "product_id": "EF01"},
    ]


def test_capture_does_not_follow_directory_symlinks_and_reports_pem_type(tmp_path: Path) -> None:
    root = tmp_path / "capture"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "private.txt").write_text("secret", encoding="utf-8")
    (root / "external").symlink_to(outside, target_is_directory=True)
    (root / "certificate.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nsecretpayload\n-----END CERTIFICATE-----\n",
        encoding="utf-8",
    )

    report = capture_tree(root)
    serialized = json.dumps(report)

    assert "private.txt" not in serialized
    assert "secretpayload" not in serialized
    pem = next(entry for entry in report["files"] if entry["path"].endswith("certificate.pem"))
    assert pem["pem_block_types"] == ["CERTIFICATE"]


def test_report_has_no_host_user_component_in_normalized_paths(tmp_path: Path) -> None:
    root = tmp_path / "home" / "jas" / "obs-studio"
    root.mkdir(parents=True)
    (root / "global.ini").write_text("[General]\nName=Rin\n", encoding="utf-8")
    os.chmod(root / "global.ini", 0o600)

    report = capture_tree(root)

    assert report["root"] == "<user-home>/obs-studio"
    assert report["files"][0]["path"] == "global.ini"


def test_cli_emits_value_free_json(tmp_path: Path) -> None:
    root = tmp_path / "obs-studio"
    root.mkdir()
    (root / "service.json").write_text('{"key":"secret-canary-123"}', encoding="utf-8")
    script = Path(__file__).parents[1] / "tools" / "shape_capture.py"

    result = subprocess.run(
        [sys.executable, str(script), str(root)], capture_output=True, text=True, check=True
    )

    assert "secret-canary-123" not in result.stdout
    assert json.loads(result.stdout)["files"][0]["detected_type"] == "json"


def test_cli_rejects_missing_capture_root(tmp_path: Path) -> None:
    script = Path(__file__).parents[1] / "tools" / "shape_capture.py"
    missing_root = tmp_path / "does-not-exist"

    result = subprocess.run(
        [sys.executable, str(script), str(missing_root)],
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 2
    assert "capture root must be an existing" in result.stderr


def test_linux_usb_inventory_reports_shapes_and_keeps_camera_serials_private(
    tmp_path: Path,
) -> None:
    sysfs = tmp_path / "sys"
    devices = [
        ("1-2", "SERIAL-ALPHA-001"),
        ("1-3", "SERIAL-BRAVO-002"),
    ]
    for index, (port, serial) in enumerate(devices):
        usb = sysfs / "devices/platform/usb" / port
        interface = usb / f"{port}:1.0"
        video = sysfs / f"devices/platform/usb/{port}/{port}:1.0/video4linux/video{index}"
        interface.mkdir(parents=True)
        video.mkdir(parents=True)
        (usb / "idVendor").write_text("1abc\n", encoding="ascii")
        (usb / "idProduct").write_text("00de\n", encoding="ascii")
        (usb / "manufacturer").write_text("Camera Maker\n", encoding="utf-8")
        (usb / "product").write_text("Studio Camera\n", encoding="utf-8")
        (usb / "serial").write_text(serial + "\n", encoding="ascii")
        node = sysfs / f"class/video4linux/video{index}"
        node.mkdir(parents=True)
        (node / "device").symlink_to(interface)

    report = capture_usb_inventory(platform="linux", sysfs_root=sysfs, environ={}, is_wsl=False)
    serialized = json.dumps(report)

    assert report["status"] == "ok"
    assert report["host_os"] == "linux"
    assert len(report["devices"]) == 2
    assert all(
        device["usb_id"] == {"vendor_id": "1ABC", "product_id": "00DE"}
        for device in report["devices"]
    )
    assert all(device["device_name"] == "Studio Camera" for device in report["devices"])
    assert all(device["manufacturer"] == "Camera Maker" for device in report["devices"])
    assert all(device["differs_only_by_instance_or_serial"] for device in report["devices"])
    assert "SERIAL-ALPHA-001" not in serialized
    assert "SERIAL-BRAVO-002" not in serialized
    assert "1ABC" in serialized
    assert "00DE" in serialized


def test_windows_usb_inventory_reports_camera_identity_without_serials() -> None:
    pnp_devices = [
        {
            "PNPDeviceID": r"USB\VID_1ABC&PID_00DE\CAMERA-SERIAL-ALPHA",
            "Name": "Lumina Camera - Raw",
            "Manufacturer": "Lumina",
            "PNPClass": "Camera",
        },
        {
            "PNPDeviceID": r"USB\VID_1ABC&PID_00DE\CAMERA-SERIAL-BRAVO",
            "Name": "Lumina Camera - Raw",
            "Manufacturer": "Lumina",
            "PNPClass": "Camera",
        },
    ]

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert "powershell.exe" in command[0].lower()
        assert kwargs["capture_output"] is True
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=json.dumps(pnp_devices),
            stderr="",
        )

    report = capture_usb_inventory(
        platform="win32", powershell_path="powershell.exe", runner=fake_run
    )
    serialized = json.dumps(report)

    assert report["status"] == "ok"
    assert report["host_os"] == "windows"
    assert len(report["devices"]) == 2
    assert all(
        device["usb_id"] == {"vendor_id": "1ABC", "product_id": "00DE"}
        for device in report["devices"]
    )
    assert all(device["device_name"] == "Lumina Camera - Raw" for device in report["devices"])
    assert all(device["manufacturer"] == "Lumina" for device in report["devices"])
    assert all(device["differs_only_by_instance_or_serial"] for device in report["devices"])
    assert len({device["instance_fingerprint"] for device in report["devices"]}) == 2
    assert "CAMERA-SERIAL" not in serialized


def test_wsl_uses_windows_pnp_inventory_instead_of_linux_sysfs(tmp_path: Path) -> None:
    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=json.dumps(
                {
                    "PNPDeviceID": r"USB\VID_1ABC&PID_00DE\HOST-CAMERA",
                    "Name": "Lumina Camera - Plus",
                    "Manufacturer": "Lumina",
                    "PNPClass": "Camera",
                }
            ),
            stderr="",
        )

    report = capture_usb_inventory(
        platform="linux",
        sysfs_root=tmp_path / "empty-sys",
        environ={"WSL_INTEROP": "/run/WSL/interop"},
        powershell_path="powershell.exe",
        runner=fake_run,
    )

    assert report["execution_environment"] == "wsl"
    assert report["host_os"] == "windows"
    assert report["devices"][0]["usb_id"] == {"vendor_id": "1ABC", "product_id": "00DE"}
    assert report["devices"][0]["device_name"] == "Lumina Camera - Plus"
    assert "HOST-CAMERA" not in json.dumps(report)


def test_wsl_reports_unavailable_when_windows_interop_is_missing(monkeypatch) -> None:
    monkeypatch.setattr("tempesttrace.shape_capture.shutil.which", lambda _name: None)
    report = capture_usb_inventory(
        platform="linux", environ={"WSL_DISTRO_NAME": "Ubuntu"}, powershell_path=""
    )

    assert report == {
        "execution_environment": "wsl",
        "host_os": "windows",
        "status": "unavailable",
        "reason": "windows_host_query_unavailable",
        "devices": [],
    }


def test_windows_inventory_skips_non_usb_pnp_ids() -> None:
    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            command, 0, stdout=json.dumps(["PCI\\VEN_1234&DEV_5678\\DEVICE"]), stderr=""
        )

    report = capture_usb_inventory(
        platform="win32", powershell_path="powershell.exe", runner=fake_run
    )

    assert report["status"] == "no_devices"
    assert report["devices"] == []


def test_linux_usb_inventory_reports_no_devices_without_echoing_sysfs_errors(
    tmp_path: Path,
) -> None:
    report = capture_usb_inventory(
        platform="linux", sysfs_root=tmp_path / "missing-sysfs", environ={}, is_wsl=False
    )

    assert report == {
        "execution_environment": "native",
        "host_os": "linux",
        "status": "unavailable",
        "reason": "video4linux_sysfs_unavailable",
        "devices": [],
    }
