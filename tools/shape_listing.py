#!/usr/bin/env python3
"""Find vendor folders, list their files, and capture their shapes in one run.

Usage:
  python tools/shape_listing.py snapshot --env-root NAME --match TEXT [--output-dir DIR]
  python tools/shape_listing.py diff BEFORE.json AFTER.json
  python tools/shape_listing.py capture --env-root NAME --match TEXT --output-dir DIR
                                         [--label LABEL] [--fingerprint-values]

--env-root names an environment variable holding a folder to search (for example
APPDATA, LOCALAPPDATA or ProgramData) and may be repeated. Directories whose name
contains a --match text (case-insensitive, repeatable) are found up to --max-depth levels
below each root. `snapshot` lists their files (path, size, modified time; no contents).
`diff` compares two snapshots to show which files an application touched. `capture` writes
a snapshot plus one value-free shape report per found directory, all as UTF-8 files.

Only the Python standard library is required.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

_SAFE_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_UNSAFE_NAME_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


def _add_search_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--env-root", action="append", required=True, metavar="NAME")
    parser.add_argument("--match", action="append", required=True, metavar="TEXT")
    parser.add_argument("--max-depth", type=int, default=3)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    snapshot = commands.add_parser("snapshot", help="list files in matching directories")
    _add_search_options(snapshot)
    snapshot.add_argument("--output-dir", type=Path)
    snapshot.add_argument("--name", default="listing")
    diff = commands.add_parser("diff", help="compare two snapshots")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    capture = commands.add_parser("capture", help="snapshot plus a shape report per directory")
    _add_search_options(capture)
    capture.add_argument("--output-dir", type=Path, required=True)
    capture.add_argument("--label", default="capture")
    capture.add_argument("--fingerprint-values", action="store_true")
    return parser


def _discover(parser: argparse.ArgumentParser, args: argparse.Namespace) -> list[tuple[str, Path]]:
    from tempesttrace.shape_listing import find_matching_directories  # noqa: PLC0415

    roots: list[tuple[str, Path]] = []
    for name in args.env_root:
        value = os.environ.get(name)
        if not value:
            parser.error(f"environment variable {name} is not set")
        roots.append((name, Path(value)))
    return find_matching_directories(roots, args.match, args.max_depth)


def _report_name(prefix: str, label: str, used: set[str]) -> str:
    root, _, relative = label.partition("/")
    leaf = relative.rsplit("/", 1)[-1] or root
    base = f"{prefix}-{_UNSAFE_NAME_CHARS.sub('_', leaf)}-{_UNSAFE_NAME_CHARS.sub('_', root)}"
    name, counter = base, 1
    while name in used:
        counter += 1
        name = f"{base}-{counter}"
    used.add(name)
    return name


def main() -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from tempesttrace.shape_capture import (  # noqa: PLC0415
        capture_tree,
        capture_usb_inventory,
        write_report,
    )
    from tempesttrace.shape_listing import (  # noqa: PLC0415
        diff_listings,
        format_diff,
        snapshot_listing,
    )

    parser = _build_parser()
    args = parser.parse_args()
    if args.command == "diff":
        try:
            before = json.loads(args.before.read_text(encoding="utf-8"))
            after = json.loads(args.after.read_text(encoding="utf-8"))
            sys.stdout.write(format_diff(diff_listings(before, after)))
        except (OSError, ValueError, KeyError, TypeError) as error:
            parser.error(f"cannot compare snapshots: {error}")
        return 0
    if args.command == "capture" and not _SAFE_LABEL.fullmatch(args.label):
        parser.error("--label may only contain letters, digits, '.', '_' and '-'")
    if args.command == "snapshot" and not _SAFE_LABEL.fullmatch(args.name):
        parser.error("--name may only contain letters, digits, '.', '_' and '-'")
    directories = _discover(parser, args)
    listing = snapshot_listing(directories)
    try:
        if args.command == "snapshot":
            if args.output_dir is None:
                json.dump(listing, sys.stdout, indent=2, ensure_ascii=False)
                sys.stdout.write("\n")
            else:
                sys.stdout.write(f"{write_report(listing, args.output_dir, args.name)}\n")
            return 0
        sys.stdout.write(f"{write_report(listing, args.output_dir, f'listing-{args.label}')}\n")
        usb = capture_usb_inventory()
        used: set[str] = set()
        for label, directory in directories:
            report = capture_tree(directory, fingerprint_values=args.fingerprint_values)
            report["usb_inventory"] = usb
            name = _report_name(f"shape-{args.label}", label, used)
            sys.stdout.write(f"{write_report(report, args.output_dir, name)}\n")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if not directories:
        sys.stderr.write("warning: no matching directories were found\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
