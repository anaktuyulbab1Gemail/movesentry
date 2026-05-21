# MoveSentry

> AI-powered security auditor for **Sui Move** smart contracts.

MoveSentry walks a Sui Move project, sends each module to a long-context
LLM with a Move-specific prompt, and produces a structured Markdown report
of capability flaws, access-control bugs, coin-handling errors, and other
common pitfalls. It also exposes a CI gate so a project can fail its
pipeline when an audit produces high-severity findings.

The tool is **provider-agnostic** — point `MOVESENTRY_BASE_URL` at any
OpenAI-compatible chat completion endpoint, including Xiaomi MiMo, Cursor's
mirror, your own local llama.cpp server, or OpenAI itself.

## Why this exists

Move audits from boutique firms cost USD 5k–15k per module-pass and take
weeks. Most Sui projects ship without one. An AI auditor:

- Catches the well-known footguns in seconds, not weeks.
- Costs <$1 per project at modern long-context token rates.
- Runs in CI on every PR.
- Frees human auditors to focus on novel logic rather than re-checking the
  same `cap_id` mistakes.

It does **not** replace a human audit for production-critical systems —
treat MoveSentry as a fast first pass and a pre-PR linter.

## Install

```bash
git clone https://github.com/anaktuyulbab1Gemail/movesentry.git
cd movesentry
python3 -m pip install -e .       # installs the `movesentry` console script
```

(No third-party deps. Stdlib `urllib` does the HTTPS calls; `tomllib` parses
`Move.toml`.)

## Configure

```bash
export MOVESENTRY_BASE_URL="https://api.openai.com/v1"   # or your provider
export MOVESENTRY_API_KEY="sk-..."
export MOVESENTRY_MODEL="gpt-4o-mini"                    # any chat-completions model
```

For Xiaomi MiMo:

```bash
export MOVESENTRY_BASE_URL="https://api.xiaomimimo.com/v1"
export MOVESENTRY_MODEL="mimo-v2.5-pro"   # or whatever the active series exposes
```

## Use

```bash
movesentry scan ./my-move-project
movesentry audit ./my-move-project --out report.md --json-out report.json
movesentry audit ./my-move-project --gate high   # CI-gate on high+
```

Try it on the included demo project (it intentionally contains four bugs):

```bash
movesentry audit examples/vulnerable_vault --out demo.md
```

## Output

A typical Markdown report:

```
# MoveSentry Audit Report — VulnerableVault v0.1.0
_Generated 2026-05-21T00:30:12+00:00 using `gpt-4o-mini`_

## Summary
- Modules scanned: 1
- Lines of Move source: 56
- Total findings: 4

| Severity | Count |
|---|---|
| 🔴 Critical | 1 |
| 🟠 High     | 1 |
| 🟡 Medium   | 1 |
| 🔵 Low      | 1 |
| ⚪ Info     | 0 |

## Findings
### 1. 🔴 Critical — Missing capability check on entry function
**Module:** `VulnerableVault::vault` (`sources/vault.move` (line ~42))
**Category:** `access-control`

`withdraw_all` is callable by any address ...

**Recommendation:** Add `cap: &AdminCap` and assert `vault.admin == ...`.
```

## Architecture

```
movesentry/
├── scanner.py      # walks Move.toml + sources/, parses cheap metadata
├── auditor.py      # OpenAI-compatible chat client, JSON-only prompt
├── report.py       # Severity, Finding, Report, Markdown rendering, CI gate
├── __main__.py     # argparse CLI: scan, audit
└── __init__.py
```

## CI gate

```yaml
# .github/workflows/audit.yml
- name: MoveSentry audit
  env:
    MOVESENTRY_API_KEY: ${{ secrets.MIMO_API_KEY }}
    MOVESENTRY_BASE_URL: https://api.xiaomimimo.com/v1
    MOVESENTRY_MODEL: mimo-v2.5-pro
  run: |
    pip install -e .
    movesentry audit ./contracts --out audit.md --gate high
- uses: actions/upload-artifact@v4
  with:
    name: audit-report
    path: audit.md
```

## Roadmap

- Per-module retry with delta context if the model rate-limits mid-batch.
- Cross-module taint tracking (track AdminCap flows between modules).
- Optional aptos-move dialect (Diem heritage diverges in coin handling).
- Auto-fix suggestions as PR comments via GitHub Action.
- Diff-mode: only audit modules touched in a PR.

## License

MIT.
