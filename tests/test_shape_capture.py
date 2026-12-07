from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from tempesttrace.shape_capture import capture_tree, describe_scalar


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
