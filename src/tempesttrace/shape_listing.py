"""Find vendor folders and list their files before and after a change.

Like ``shape_capture`` this module is standard library only and never reads file contents.
Snapshots record relative paths, sizes and modification times so a before/after diff shows
which files a vendor application touches, without guessing where it stores its state.
"""

from __future__ import annotations

import datetime as dt
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from tempesttrace.shape_capture import safe_path, walk_files


def find_matching_directories(
    roots: Sequence[tuple[str, Path]], needles: Sequence[str], max_depth: int
) -> list[tuple[str, Path]]:
    """Find directories whose name contains any needle, up to ``max_depth`` below a root.

    Matching is case-insensitive. Matches are not searched further. Symlinks and missing
    roots are skipped. Each result is ``(label, path)`` with ``label`` as ``ROOT/relative``.
    """
    lowered = [needle.casefold() for needle in needles if needle]
    found: list[tuple[str, Path]] = []
    for label, root in roots:
        if root.is_symlink() or not root.is_dir():
            continue
        for current, dirs, _files in os.walk(root, followlinks=False):
            current_path = Path(current)
            depth = len(current_path.relative_to(root).parts)
            kept: list[str] = []
            for name in sorted(dirs):
                candidate = current_path / name
                if candidate.is_symlink():
                    continue
                if any(needle in name.casefold() for needle in lowered):
                    relative = candidate.relative_to(root).as_posix()
                    found.append((f"{label}/{safe_path(relative)}", candidate))
                else:
                    kept.append(name)
            dirs[:] = kept if depth + 1 < max_depth else []
    return sorted(found, key=lambda item: item[0])


def snapshot_listing(directories: Sequence[tuple[str, Path]]) -> dict[str, Any]:
    """List every regular file beneath each directory (path, size, mtime) without contents."""
    listed: list[dict[str, Any]] = []
    for label, directory in directories:
        files, skipped = walk_files(directory)
        entries: list[dict[str, Any]] = []
        for path in files:
            try:
                info = path.stat(follow_symlinks=False)
            except OSError:
                continue
            entries.append(
                {
                    "path": safe_path(path.relative_to(directory).as_posix()),
                    "size_bytes": info.st_size,
                    "modified_utc": dt.datetime.fromtimestamp(info.st_mtime, tz=dt.UTC).isoformat(),
                }
            )
        record: dict[str, Any] = {"label": label, "files": entries}
        if skipped:
            record["skipped_directories"] = skipped
        listed.append(record)
    return {"directories": listed}


def _index(listing: Mapping[str, Any]) -> dict[str, dict[str, tuple[Any, Any]]]:
    return {
        directory["label"]: {
            entry["path"]: (entry["size_bytes"], entry["modified_utc"])
            for entry in directory["files"]
        }
        for directory in listing["directories"]
    }


def diff_listings(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, list[str]]:
    """Compare two snapshots: added, removed and changed files, and appearing folders."""
    old, new = _index(before), _index(after)
    added: list[str] = []
    removed: list[str] = []
    changed: list[str] = []
    for label in sorted(old.keys() | new.keys()):
        old_files, new_files = old.get(label, {}), new.get(label, {})
        added += [f"{label}/{path}" for path in sorted(new_files.keys() - old_files.keys())]
        removed += [f"{label}/{path}" for path in sorted(old_files.keys() - new_files.keys())]
        changed += [
            f"{label}/{path}"
            for path in sorted(old_files.keys() & new_files.keys())
            if old_files[path] != new_files[path]
        ]
    return {
        "new_directories": sorted(new.keys() - old.keys()),
        "missing_directories": sorted(old.keys() - new.keys()),
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def format_diff(diff: Mapping[str, Sequence[str]]) -> str:
    """Render a diff as ``+``/``-``/``~`` lines followed by a one-line summary."""
    lines = [f"+ [directory] {label}" for label in diff["new_directories"]]
    lines += [f"- [directory] {label}" for label in diff["missing_directories"]]
    lines += [f"+ {path}" for path in diff["added"]]
    lines += [f"- {path}" for path in diff["removed"]]
    lines += [f"~ {path}" for path in diff["changed"]]
    lines.append(
        f"{len(diff['added'])} added, {len(diff['removed'])} removed, "
        f"{len(diff['changed'])} changed"
    )
    return "\n".join(lines) + "\n"
