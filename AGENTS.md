# AGENTS.md

## Purpose
This repo is a workspace for ad hoc investigations of different types.

The goal is clarity and containment, not a rigid universal template.

## Core Rules
- Keep each investigation fully contained in one folder under `cases/`.
- Name new cases as `cases/<yyyy-mm-dd>-<slug>/`.
- If an existing case structure fits the new work, reuse it.
- If it does not fit, create a case-specific structure that matches the investigation.
- Document the chosen structure and objective in that case's `README.md`.

## Shared vs Case-Specific Code
- Put reusable tooling in top-level `scripts/`.
- Put one-off or experimental code for a single case inside that case folder (typically `cases/<case-id>/scripts/`).
- Promote code from case-specific to shared only when it is clearly reusable.

## Dependencies
- Use the shared project environment (`pyproject.toml`, `uv.lock`).
- Use `uv` from the repo virtual environment at `.venv/bin/uv` (after `uv sync`), not a globally installed `uv`.
- Do not create per-case dependency files or per-case virtual environments.
- If a new shared dependency is required, add it once at repo level.

## Artifacts and Output
- Keep raw artifacts, notes, and generated results inside the case folder.
- Avoid writing investigation output at repo root.
- Preserve timestamps and source context in evidence files where possible.

## Suggested (Optional) Scaffold
Use when it helps:

- `inputs/`
- `scripts/`
- `notes/`
- `evidence/raw/`
- `results/`

Template and helper:

- `cases/_template/`
- `scripts/new_case.py`

## Existing Data
Legacy root-level output has been migrated to:

- `cases/2026-02-12-scam-offer-host-legacy/results/`
