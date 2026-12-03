#!/usr/bin/env python3
"""Runs cross-runtime XSP v1.0 interoperability verification across Python and .NET 10."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run_step(cmd: list[str]) -> None:
    print(f"> {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=ROOT)
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)


def main() -> int:
    run_step([sys.executable, "shared/test-vectors/generate_vectors.py", "--verify"])
    run_step([sys.executable, "-m", "unittest", "discover", "-s", "tests/unit", "-v"])
    run_step(["dotnet", "run", "--project", "apps/windows/XShare.Windows.Tests/XShare.Windows.Tests.csproj"])
    print("All offline cross-runtime XSP v1.0 interoperability checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
