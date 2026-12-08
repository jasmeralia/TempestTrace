#!/usr/bin/env python3
"""Print a value-free shape inventory for a configuration tree.

Usage: python tools/shape_capture.py PATH

Only the Python standard library is required. The source tree is added to the import path
so the script also works from an uninstalled checkout.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="configuration folder to inspect read-only")
    args = parser.parse_args()
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
        from tempesttrace.shape_capture import capture_tree, capture_usb_inventory  # noqa: PLC0415

        report = capture_tree(args.path)
        report["usb_inventory"] = capture_usb_inventory()
    except (OSError, ValueError) as error:
        parser.error(str(error))
    json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
