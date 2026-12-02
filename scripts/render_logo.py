#!/usr/bin/env python3
"""Render assets/logo.svg to assets/logo.png."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SVG = ROOT / "assets" / "logo.svg"
PNG = ROOT / "assets" / "logo.png"


def main() -> int:
    if not SVG.is_file():
        print(f"Missing {SVG}", file=sys.stderr)
        return 1
    rsvg = shutil.which("rsvg-convert")
    if rsvg:
        subprocess.check_call([rsvg, "-w", "512", "-h", "512", "-o", str(PNG), str(SVG)])
        return 0
    try:
        import cairosvg
    except ImportError:
        print("Install librsvg (rsvg-convert) or cairosvg to render the logo.", file=sys.stderr)
        return 1
    cairosvg.svg2png(url=str(SVG), write_to=str(PNG), output_width=512, output_height=512)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
