#!/usr/bin/env python3
"""Print a value-free shape inventory for a configuration tree.

Usage: python tools/shape_capture.py PATH [--fingerprint-values] [--output-dir DIR [--name NAME]]

Without --output-dir the JSON report goes to stdout. With it, the report is written as
UTF-8 to DIR/NAME-YYYYMMDD-HHMMSS.json (NAME defaults to obs-shape) and the path is
printed. Writing the file directly avoids shells that re-encode redirected output, such
as Windows PowerShell, which produces UTF-16.

--fingerprint-values adds a truncated hash to long string values so captures taken before
and after a change (for example a sign-out and sign-in) can be compared. Short values are
never hashed. Fingerprints are pseudonymous and stable, so keep such reports local.

Only the Python standard library is required. The source tree is added to the import path
so the script also works from an uninstalled checkout.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="configuration folder to inspect read-only")
    parser.add_argument("--output-dir", type=Path, help="write a timestamped UTF-8 report here")
    parser.add_argument("--name", default="obs-shape", help="report file name prefix")
    parser.add_argument(
        "--fingerprint-values",
        action="store_true",
        help="add truncated hashes of long string values for before/after comparison",
    )
    args = parser.parse_args()
    if not _SAFE_NAME.fullmatch(args.name):
        parser.error("--name may only contain letters, digits, '.', '_' and '-'")
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
        from tempesttrace.shape_capture import (  # noqa: PLC0415
            capture_tree,
            capture_usb_inventory,
            write_report,
        )

        report = capture_tree(args.path, fingerprint_values=args.fingerprint_values)
        report["usb_inventory"] = capture_usb_inventory()
        if args.output_dir is None:
            json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
            return 0
        target = write_report(report, args.output_dir, args.name)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    sys.stdout.write(f"{target}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
