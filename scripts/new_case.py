#!/usr/bin/env python3
"""Create a suggested case scaffold under cases/ for ad hoc investigations."""

from __future__ import annotations

import argparse
import re
from datetime import date
from pathlib import Path


def slugify(value: str) -> str:
    value = value.strip().lower()
    value = re.sub(r"[^a-z0-9]+", "-", value)
    value = re.sub(r"-{2,}", "-", value)
    return value.strip("-")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create a new investigation case directory with a suggested layout."
    )
    parser.add_argument(
        "name",
        help="Short case name. Example: suspicious-horstai-domain",
    )
    parser.add_argument(
        "--date",
        default=date.today().isoformat(),
        help="Case date prefix in YYYY-MM-DD format (default: today).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Create files even if the directory already exists.",
    )
    parser.add_argument(
        "--base-dir",
        default="cases",
        help="Base directory for cases (default: cases).",
    )
    return parser.parse_args()


def write_if_missing(path: Path, content: str, force: bool) -> None:
    if path.exists() and not force:
        return
    path.write_text(content, encoding="utf-8")


def main() -> None:
    args = parse_args()
    slug = slugify(args.name)
    if not slug:
        raise SystemExit("Case name must contain at least one letter or number.")

    case_id = f"{args.date}-{slug}"
    case_dir = Path(args.base_dir) / case_id

    for relative in (
        "inputs",
        "scripts",
        "results",
        "evidence/raw",
        "notes",
    ):
        (case_dir / relative).mkdir(parents=True, exist_ok=True)

    write_if_missing(
        case_dir / "README.md",
        "\n".join(
            [
                f"# {case_id}",
                "",
                "## Objective",
                "- Describe what to investigate and what answers are needed.",
                "",
                "## Scope",
                "- Domains/assets in scope:",
                "- Explicitly out of scope:",
                "",
                "## Quick Start",
                "1. Add starting URLs/domains to `inputs/targets.txt`.",
                "2. Put ad hoc code in `scripts/`.",
                "3. Write generated outputs to `results/`.",
                "4. Change this layout if this case needs a different structure.",
            ]
        )
        + "\n",
        force=args.force,
    )

    write_if_missing(
        case_dir / "inputs" / "targets.txt",
        "# One seed per line. URLs or domains.\n",
        force=args.force,
    )
    write_if_missing(
        case_dir / "notes" / "timeline.md",
        "# Timeline\n\n- YYYY-MM-DD HH:MM UTC: case created.\n",
        force=args.force,
    )

    for gitkeep in (
        case_dir / "scripts" / ".gitkeep",
        case_dir / "results" / ".gitkeep",
        case_dir / "evidence" / "raw" / ".gitkeep",
    ):
        write_if_missing(gitkeep, "", force=args.force)

    print(f"Created case scaffold: {case_dir}")


if __name__ == "__main__":
    main()
