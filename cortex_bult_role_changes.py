#!/usr/bin/env python3
# Copyright 2026 The cortex-bulk-user-editor contributors
#
# SPDX-License-Identifier: Apache-2.0
#
# See LICENSE for the full Apache License, Version 2.0.
#
# ADDITIONAL DISCLAIMER: THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY
# OF ANY KIND. NOT A PALO ALTO NETWORKS PRODUCT. USE AT YOUR OWN RISK.
"""Deprecated wrapper — forwards to cortex-bulk-role-updater.py."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parent
    real = root / "cortex-bulk-role-updater.py"
    if not real.is_file():
        print(f"Error: missing {real.name} next to this file.", file=sys.stderr)
        raise SystemExit(2)
    print(
        "Note: use cortex-bulk-role-updater.py (this wrapper may be removed later).",
        file=sys.stderr,
    )
    raise SystemExit(subprocess.call([sys.executable, str(real), *sys.argv[1:]]))


if __name__ == "__main__":
    main()
