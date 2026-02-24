# Cases

Each investigation should live in exactly one folder under `cases/`.

The internal structure is flexible:

- Reuse an existing case structure when it fits.
- If it does not fit, define a case-specific structure.
- In either path, keep all case artifacts contained in that case folder.

Suggested common folders (optional):

- `inputs/`: target list, scope files, prompts.
- `scripts/`: one-off scripts for this case.
- `notes/`: timeline and analyst notes.
- `evidence/raw/`: raw fetched files and captures.
- `results/`: generated outputs (JSON, markdown, tables).

Reusable tooling belongs in top-level `scripts/`.

Create a new case:

```bash
uv run python scripts/new_case.py "domain-x-phishing-check"
```

Use `cases/_template/` as an optional starting point.
