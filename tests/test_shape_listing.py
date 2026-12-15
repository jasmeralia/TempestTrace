from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from tempesttrace.shape_listing import (
    diff_listings,
    find_matching_directories,
    format_diff,
    snapshot_listing,
)

TOOL = Path(__file__).parents[1] / "tools" / "shape_listing.py"


def _tree(base: Path) -> None:
    (base / "Lovense" / "Remote").mkdir(parents=True)
    (base / "Lovense" / "Remote" / "settings.json").write_text("{}", encoding="utf-8")
    (base / "obs-studio" / "logs").mkdir(parents=True)
    (base / "obs-studio" / "logs" / "a.txt").write_text("x", encoding="utf-8")
    (base / "Other" / "Deep" / "er" / "lovense-cache").mkdir(parents=True)
    (base / "Unrelated").mkdir()
    (base / "Unrelated" / "f.txt").write_text("x", encoding="utf-8")


def test_find_matching_directories_is_case_insensitive_and_depth_bounded(
    tmp_path: Path,
) -> None:
    _tree(tmp_path)

    shallow = find_matching_directories([("ROOT", tmp_path)], ["lovense", "obs-studio"], 1)
    deep = find_matching_directories([("ROOT", tmp_path)], ["lovense", "obs-studio"], 4)

    assert [label for label, _ in shallow] == ["ROOT/Lovense", "ROOT/obs-studio"]
    assert [label for label, _ in deep] == [
        "ROOT/Lovense",
        "ROOT/Other/Deep/er/lovense-cache",
        "ROOT/obs-studio",
    ]


def test_find_matching_directories_does_not_descend_into_matches(tmp_path: Path) -> None:
    (tmp_path / "Lovense" / "nested-lovense").mkdir(parents=True)

    found = find_matching_directories([("ROOT", tmp_path)], ["lovense"], 3)

    assert [label for label, _ in found] == ["ROOT/Lovense"]


def test_find_matching_directories_ignores_missing_roots_and_symlinks(tmp_path: Path) -> None:
    real = tmp_path / "real" / "Lovense"
    real.mkdir(parents=True)
    (tmp_path / "link").symlink_to(tmp_path / "real", target_is_directory=True)

    found = find_matching_directories(
        [("MISSING", tmp_path / "missing"), ("ROOT", tmp_path / "link")], ["lovense"], 3
    )

    assert found == []


def test_find_matching_directories_skips_symlinked_children(tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "Lovense-link").symlink_to(tmp_path / "real", target_is_directory=True)

    assert find_matching_directories([("ROOT", tmp_path)], ["lovense"], 2) == []


def test_snapshot_lists_files_with_relative_paths_and_counts_caches(tmp_path: Path) -> None:
    _tree(tmp_path)
    cache = tmp_path / "Lovense" / "GPUCache"
    cache.mkdir()
    (cache / "blob").write_bytes(b"12345")

    snapshot = snapshot_listing(find_matching_directories([("ROOT", tmp_path)], ["lovense"], 1))

    [directory] = snapshot["directories"]
    assert directory["label"] == "ROOT/Lovense"
    assert [entry["path"] for entry in directory["files"]] == ["Remote/settings.json"]
    assert directory["files"][0]["size_bytes"] == 2
    assert directory["skipped_directories"][0]["file_count"] == 1


def test_diff_reports_added_removed_and_changed_files() -> None:
    def listing(files: dict[str, tuple[int, str]]) -> dict[str, object]:
        return {
            "directories": [
                {
                    "label": "ROOT/Lovense",
                    "files": [
                        {"path": path, "size_bytes": size, "modified_utc": mtime}
                        for path, (size, mtime) in files.items()
                    ],
                }
            ]
        }

    before = listing({"keep": (1, "t1"), "gone": (2, "t1"), "grow": (3, "t1"), "touch": (4, "t1")})
    after = listing({"keep": (1, "t1"), "new": (9, "t2"), "grow": (5, "t2"), "touch": (4, "t2")})

    diff = diff_listings(before, after)

    assert diff["added"] == ["ROOT/Lovense/new"]
    assert diff["removed"] == ["ROOT/Lovense/gone"]
    assert diff["changed"] == ["ROOT/Lovense/grow", "ROOT/Lovense/touch"]
    text = format_diff(diff)
    assert "+ ROOT/Lovense/new" in text
    assert "- ROOT/Lovense/gone" in text
    assert "~ ROOT/Lovense/grow" in text


def test_diff_reports_directories_that_appear_or_disappear() -> None:
    before = {"directories": [{"label": "ROOT/A", "files": []}]}
    after = {"directories": [{"label": "ROOT/B", "files": []}]}

    diff = diff_listings(before, after)

    assert diff["new_directories"] == ["ROOT/B"]
    assert diff["missing_directories"] == ["ROOT/A"]


def _run(*args: str, env_root: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if env_root is not None:
        env["TT_TEST_ROOT"] = str(env_root)
    return subprocess.run(
        [sys.executable, str(TOOL), *args], capture_output=True, text=True, check=False, env=env
    )


def test_cli_snapshot_and_diff_round_trip(tmp_path: Path) -> None:
    root = tmp_path / "base"
    _tree(root)
    out = tmp_path / "out"
    args = ["--env-root", "TT_TEST_ROOT", "--match", "lovense", "--output-dir", str(out)]

    first = _run("snapshot", *args, "--name", "before", env_root=root)
    (root / "Lovense" / "Remote" / "session.json").write_text("{}", encoding="utf-8")
    second = _run("snapshot", *args, "--name", "after", env_root=root)

    assert first.returncode == 0, first.stderr
    assert second.returncode == 0, second.stderr
    before = Path(first.stdout.strip())
    after = Path(second.stdout.strip())
    diff = _run("diff", str(before), str(after))
    assert diff.returncode == 0, diff.stderr
    assert "+ TT_TEST_ROOT/Lovense/Remote/session.json" in diff.stdout


def test_cli_capture_writes_listing_and_one_shape_report_per_directory(tmp_path: Path) -> None:
    root = tmp_path / "base"
    _tree(root)
    (root / "Lovense" / "Remote" / "settings.json").write_text(
        '{"token": "canary-secret-value-123456"}', encoding="utf-8"
    )
    out = tmp_path / "out"

    result = _run(
        "capture",
        "--env-root",
        "TT_TEST_ROOT",
        "--match",
        "lovense",
        "--match",
        "obs-studio",
        "--output-dir",
        str(out),
        "--label",
        "baseline",
        env_root=root,
    )

    assert result.returncode == 0, result.stderr
    names = sorted(path.name for path in out.iterdir())
    assert any(name.startswith("listing-baseline-") for name in names)
    assert any(name.startswith("shape-baseline-Lovense-") for name in names)
    assert any(name.startswith("shape-baseline-obs-studio-") for name in names)
    combined = "".join(path.read_text(encoding="utf-8") for path in out.iterdir())
    assert "canary-secret-value-123456" not in combined
    shape = next(path for path in out.iterdir() if path.name.startswith("shape-baseline-Lovense"))
    assert json.loads(shape.read_text(encoding="utf-8"))["files"][0]["path"] == (
        "Remote/settings.json"
    )


def test_cli_rejects_unknown_env_root_and_unsafe_label(tmp_path: Path) -> None:
    missing = _run("snapshot", "--env-root", "TT_DOES_NOT_EXIST", "--match", "x")
    unsafe = _run(
        "capture", "--env-root", "TT_TEST_ROOT", "--match", "x", "--label", "../x",
        "--output-dir", str(tmp_path), env_root=tmp_path,
    )  # fmt: skip

    assert missing.returncode == 2
    assert "TT_DOES_NOT_EXIST" in missing.stderr
    assert unsafe.returncode == 2
    assert "--label" in unsafe.stderr
