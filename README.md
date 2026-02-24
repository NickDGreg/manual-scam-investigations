# Investigation Workspace

This repo is for ad hoc investigations with one shared Python environment.

The structure is intentionally flexible because investigation types vary.

Primary rule: each investigation is clearly contained in a single folder under `cases/`.

## Setup Once

```bash
uv sync
```

All investigations use this same `pyproject.toml`. Avoid per-case virtualenvs or per-case dependency files.

## Default Layout (Not Mandatory)

```text
scripts/                      # shared reusable tooling for all cases
cases/
  _template/                  # optional starter structure
  <yyyy-mm-dd>-<slug>/
    ...                       # choose folders that fit the case
wordlists/                    # shared wordlists used by tooling
```

## Start A New Case

```bash
uv run python scripts/new_case.py "domain-x-investigation"
```

This creates a suggested scaffold. Keep it, trim it, or replace parts based on the case.

## Containment Guidelines

- Shared reusable automation: `scripts/`
- One-off case code, notes, raw artifacts, and outputs: inside that case folder
- Avoid writing investigation artifacts to repo root

## Shared Tools

### 1) Crawl and profile suspicious landing pages

```bash
CASE="cases/2026-02-19-domain-x-investigation"
RUN="$CASE/results/scam_investigator_run_001"

uv run python scripts/scam_investigator.py \
  "https://example-seed-1.test" \
  "https://example-seed-2.test" \
  --allow-subdomains \
  --max-pages 200 \
  --max-depth 4 \
  --path-wordlist wordlists/common-web-paths.txt \
  --output-dir "$RUN"
```

### 2) Build a compact triage summary

```bash
uv run python scripts/triage_findings.py "$RUN/findings.json" \
  --output-json "$RUN/triage_summary.json" \
  --output-md "$RUN/triage_summary.md"
```

Use these tools when they fit. Cases that need different methods should use their own scripts and layout inside the case folder.

## Existing Data Migration

The original root-level `output/` artifacts were moved to:

- `cases/2026-02-12-scam-offer-host-legacy/results/`

## Safety Notes

- Only investigate assets you are authorized to analyze.
- Keep request rate conservative (`--delay`) to reduce disruption and legal risk.
- Preserve timestamps, raw URLs, and generated outputs as evidence.
