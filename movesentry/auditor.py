"""LLM-driven auditor — sends each Move module to an OpenAI-compatible chat
completion endpoint and parses structured findings.

The LLM is instructed to return JSON with a strict schema; we parse defensively
and fall back to recording a single ParseError finding rather than crashing.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from movesentry.report import Finding, Report, Severity
from movesentry.scanner import ModuleSource, ProjectScan

log = logging.getLogger("movesentry.auditor")


SYSTEM_PROMPT = """You are MoveSentry, an expert auditor of Sui Move smart \
contracts. You read Move source code and identify security flaws, semantic \
bugs, and risky patterns specific to Sui's object-centric model.

Focus areas (do not fabricate findings outside these unless severe):
- Access control: missing capability checks, public functions exposing \
  privileged behavior, entry-fun reachability from any address.
- Capability handling: unsoundly stored, copied (when not `copy`), or \
  destroyed capabilities; OneTimeWitness misuse.
- Coin & balance: incorrect Coin<T> arithmetic, unmerged change, missing \
  zero-coin destruction, balance underflow guards bypassed.
- Object ownership: incorrect transfer/share patterns, dynamic-field \
  abuses, frozen-vs-shared confusion.
- Arithmetic: overflow/underflow when not using checked math, magic \
  constants, off-by-one in bit shifts.
- Reentrancy adjacents: hot-potato bypass, abort-safe invariants, missing \
  `let _ = ...` consumption.
- Upgrade hazards: type signatures relied on by other modules, hard-coded \
  package addresses, breaking changes to public structs.
- Initialization: `init` reachable twice, witness type forge-ability.
- General code quality only when it materially affects safety.

Output strictly the JSON object schema below. NEVER add prose, markdown, or \
preamble. The first character of your response must be `{`.

Schema:
{
  "summary": "<= 200 chars overview of this module's risk posture",
  "findings": [
    {
      "title":          "short imperative title, <80 chars",
      "severity":       "critical" | "high" | "medium" | "low" | "info",
      "category":       "access-control" | "capability" | "coin-handling" |
                        "object-ownership" | "arithmetic" | "reentrancy" |
                        "upgrade" | "initialization" | "general",
      "description":    "1-3 paragraphs explaining the issue",
      "line_hint":      <integer line number, optional>,
      "code_snippet":   "the exact offending Move source, <= 30 lines",
      "recommendation": "concrete fix, ideally with a code sketch"
    }
  ]
}

If the module has no real issues, return {"summary": "...", "findings": []}.
Do not invent issues to fill space. A short clean report is better than a \
long noisy one."""


USER_PROMPT_TEMPLATE = """Audit this Move module. Return JSON only.

Project: {project}
Module FQN: {fqn}
File: {relpath}
Lines: {lines}

Pre-parsed metadata (for your reference, the source is authoritative):
- Public functions: {public_fns}
- Entry functions: {entry_fns}
- Structs: {structs}

```move
{source}
```"""


@dataclass
class AuditorConfig:
    """Provider-agnostic OpenAI-compatible chat completion config."""

    base_url: str = "https://api.openai.com/v1"
    api_key: str = ""
    model: str = "gpt-4o-mini"
    timeout_seconds: int = 120
    max_retries: int = 3
    backoff_seconds: float = 4.0
    max_tokens: int = 4096
    temperature: float = 0.0
    request_log_dir: Path | None = None  # optional: dump every req/resp here

    @classmethod
    def from_env(cls) -> "AuditorConfig":
        return cls(
            base_url=os.getenv("MOVESENTRY_BASE_URL", "https://api.openai.com/v1").rstrip("/"),
            api_key=os.getenv("MOVESENTRY_API_KEY", os.getenv("OPENAI_API_KEY", "")),
            model=os.getenv("MOVESENTRY_MODEL", "gpt-4o-mini"),
            timeout_seconds=int(os.getenv("MOVESENTRY_TIMEOUT", "120")),
            max_retries=int(os.getenv("MOVESENTRY_RETRIES", "3")),
            max_tokens=int(os.getenv("MOVESENTRY_MAX_TOKENS", "4096")),
        )


class AuditorError(RuntimeError):
    pass


class Auditor:
    """LLM-backed auditor.

    Usage:
        cfg = AuditorConfig.from_env()
        auditor = Auditor(cfg)
        report = auditor.audit_project(scan)
    """

    def __init__(self, config: AuditorConfig | None = None):
        self.config = config or AuditorConfig.from_env()
        if not self.config.api_key:
            log.warning(
                "No API key set (MOVESENTRY_API_KEY or OPENAI_API_KEY). "
                "Calls will be made unauthenticated and likely rejected."
            )
        if self.config.request_log_dir is not None:
            self.config.request_log_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def audit_project(self, scan: ProjectScan) -> Report:
        report = Report.new(
            project_name=scan.package_name,
            project_version=scan.package_version,
            model_used=self.config.model,
        )
        start = time.time()
        for module in scan.modules:
            log.info("auditing %s (%d lines, ~%d tok)",
                     module.fqn, module.line_count, module.estimated_tokens())
            try:
                self._audit_module_into(module, report)
            except AuditorError as e:
                log.error("auditor failed on %s: %s", module.fqn, e)
                report.add_finding(
                    Finding(
                        title="Auditor failed to audit this module",
                        severity=Severity.INFO,
                        module_fqn=module.fqn,
                        relpath=module.relpath,
                        description=f"The LLM auditor errored: {e}",
                        category="general",
                    )
                )
                report.notes.append(f"{module.fqn}: {e}")
        report.modules_scanned = len(scan.modules)
        report.total_lines = scan.total_lines
        report.elapsed_seconds = time.time() - start
        return report

    # ------------------------------------------------------------------
    # Per-module orchestration
    # ------------------------------------------------------------------

    def _audit_module_into(self, module: ModuleSource, report: Report) -> None:
        user_prompt = USER_PROMPT_TEMPLATE.format(
            project=module.package_name,
            fqn=module.fqn,
            relpath=module.relpath,
            lines=module.line_count,
            public_fns=", ".join(module.public_functions) or "(none)",
            entry_fns=", ".join(module.entry_functions) or "(none)",
            structs=", ".join(f"{n}({a})" for n, a in module.structs) or "(none)",
            source=module.source,
        )
        raw = self._chat(SYSTEM_PROMPT, user_prompt, module_fqn=module.fqn)
        self._save_artifact(module.fqn, "raw.txt", raw)

        try:
            data = self._parse_json(raw)
        except ValueError as e:
            report.add_finding(
                Finding(
                    title="Auditor returned non-JSON output",
                    severity=Severity.INFO,
                    module_fqn=module.fqn,
                    relpath=module.relpath,
                    description=(
                        "The LLM ignored the JSON-only instruction. Raw output "
                        f"saved to artifact log if request_log_dir is set. Error: {e}"
                    ),
                    code_snippet=raw[:1000],
                    category="general",
                )
            )
            return

        if isinstance(data.get("summary"), str) and data["summary"].strip():
            report.notes.append(f"{module.fqn}: {data['summary'].strip()}")

        for fdata in data.get("findings", []) or []:
            if not isinstance(fdata, dict):
                continue
            try:
                fdata.setdefault("module_fqn", module.fqn)
                fdata.setdefault("relpath", module.relpath)
                report.add_finding(Finding.from_dict(fdata))
            except (ValueError, KeyError) as e:
                log.warning("skipping malformed finding in %s: %s", module.fqn, e)

    # ------------------------------------------------------------------
    # Transport
    # ------------------------------------------------------------------

    def _chat(self, system: str, user: str, *, module_fqn: str) -> str:
        url = f"{self.config.base_url}/chat/completions"
        body = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        data = json.dumps(body).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        last_err: Exception | None = None
        for attempt in range(1, self.config.max_retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                    payload = resp.read()
                self._save_artifact(module_fqn, f"resp_attempt{attempt}.json", payload.decode("utf-8", errors="replace"))
                resp_obj = json.loads(payload)
                content = (
                    resp_obj.get("choices", [{}])[0]
                    .get("message", {})
                    .get("content", "")
                )
                if not content:
                    raise AuditorError("Empty content from chat completion")
                return content
            except urllib.error.HTTPError as e:
                body_txt = ""
                try:
                    body_txt = e.read().decode("utf-8", errors="replace")
                except Exception:
                    pass
                last_err = AuditorError(f"HTTP {e.code}: {body_txt[:300]}")
                # Don't retry 4xx auth errors
                if 400 <= e.code < 500 and e.code not in (408, 425, 429):
                    raise last_err
            except urllib.error.URLError as e:
                last_err = AuditorError(f"network error: {e.reason}")
            except (json.JSONDecodeError, KeyError) as e:
                last_err = AuditorError(f"bad response shape: {e}")

            if attempt < self.config.max_retries:
                sleep_for = self.config.backoff_seconds * (2 ** (attempt - 1))
                log.info("retrying %s in %.1fs (%s)", module_fqn, sleep_for, last_err)
                time.sleep(sleep_for)

        assert last_err is not None
        raise last_err

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_json(raw: str) -> dict[str, Any]:
        """Parse JSON, tolerant of stray prose around the object."""
        s = raw.strip()
        # Strip markdown fences if the model couldn't help itself.
        if s.startswith("```"):
            s = re.sub(r"^```(?:json)?\s*|\s*```$", "", s, flags=re.S)
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            # Find the first {...} block and parse it.
            m = re.search(r"\{.*\}", s, flags=re.S)
            if not m:
                raise ValueError("no JSON object found in response")
            obj = json.loads(m.group(0))
        if not isinstance(obj, dict):
            raise ValueError("top-level JSON is not an object")
        if "findings" not in obj:
            obj["findings"] = []
        return obj

    def _save_artifact(self, module_fqn: str, name: str, body: str) -> None:
        if self.config.request_log_dir is None:
            return
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", module_fqn)
        path = self.config.request_log_dir / f"{safe}__{name}"
        try:
            path.write_text(body, encoding="utf-8")
        except OSError as e:
            log.warning("artifact write failed for %s: %s", path, e)
