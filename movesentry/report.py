"""Structured audit report types and Markdown rendering."""

from __future__ import annotations

import enum
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path


class Severity(str, enum.Enum):
    """Industry-standard 5-level severity scale, lower-cased for JSON."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def emoji(self) -> str:
        return {
            "critical": "🔴",
            "high": "🟠",
            "medium": "🟡",
            "low": "🔵",
            "info": "⚪",
        }[self.value]

    @property
    def order(self) -> int:
        # Lower order = more severe; used for sorting findings.
        return ["critical", "high", "medium", "low", "info"].index(self.value)


@dataclass
class Finding:
    """A single issue identified by the auditor in one module."""

    title: str
    severity: Severity
    module_fqn: str
    relpath: str
    description: str
    line_hint: int | None = None
    code_snippet: str | None = None
    recommendation: str | None = None
    category: str = "general"  # access-control, coin-handling, capability, ...

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        sev = data.get("severity", "info")
        if isinstance(sev, str):
            sev = Severity(sev.lower())
        return cls(
            title=data.get("title", "(untitled)"),
            severity=sev,
            module_fqn=data.get("module_fqn", "?"),
            relpath=data.get("relpath", "?"),
            description=data.get("description", ""),
            line_hint=data.get("line_hint"),
            code_snippet=data.get("code_snippet"),
            recommendation=data.get("recommendation"),
            category=data.get("category", "general"),
        )


@dataclass
class Report:
    """Audit report for a whole Move project."""

    project_name: str
    project_version: str
    generated_at: str
    model_used: str
    findings: list[Finding] = field(default_factory=list)
    modules_scanned: int = 0
    total_lines: int = 0
    elapsed_seconds: float = 0.0
    notes: list[str] = field(default_factory=list)

    @classmethod
    def new(cls, project_name: str, project_version: str, model_used: str) -> "Report":
        return cls(
            project_name=project_name,
            project_version=project_version,
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            model_used=model_used,
        )

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def by_severity(self) -> dict[Severity, list[Finding]]:
        out: dict[Severity, list[Finding]] = {s: [] for s in Severity}
        for f in self.findings:
            out[f.severity].append(f)
        return out

    def summary_counts(self) -> dict[str, int]:
        c = {s.value: 0 for s in Severity}
        for f in self.findings:
            c[f.severity.value] += 1
        return c

    def to_dict(self) -> dict:
        return {
            "project_name": self.project_name,
            "project_version": self.project_version,
            "generated_at": self.generated_at,
            "model_used": self.model_used,
            "modules_scanned": self.modules_scanned,
            "total_lines": self.total_lines,
            "elapsed_seconds": self.elapsed_seconds,
            "summary": self.summary_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "notes": self.notes,
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def to_markdown(self) -> str:
        counts = self.summary_counts()
        total = sum(counts.values())
        lines: list[str] = []
        lines.append(f"# MoveSentry Audit Report — {self.project_name} v{self.project_version}")
        lines.append("")
        lines.append(f"_Generated {self.generated_at} using `{self.model_used}`_")
        lines.append("")
        lines.append("## Summary")
        lines.append("")
        lines.append(f"- Modules scanned: **{self.modules_scanned}**")
        lines.append(f"- Lines of Move source: **{self.total_lines}**")
        lines.append(f"- Total findings: **{total}**")
        lines.append(f"- Elapsed: {self.elapsed_seconds:.1f}s")
        lines.append("")
        lines.append("| Severity | Count |")
        lines.append("|---|---|")
        for sev in Severity:
            lines.append(f"| {sev.emoji} {sev.value.title()} | {counts[sev.value]} |")
        lines.append("")
        if self.notes:
            lines.append("### Auditor notes")
            for n in self.notes:
                lines.append(f"- {n}")
            lines.append("")

        if not self.findings:
            lines.append("## Findings")
            lines.append("")
            lines.append("_No findings recorded. The audit either found a clean codebase or the LLM returned an empty list. Review notes above before relying on a clean bill of health._")
            return "\n".join(lines) + "\n"

        # Sort findings: severity ascending (most severe first), then module name.
        sorted_findings = sorted(self.findings, key=lambda f: (f.severity.order, f.module_fqn, f.title))

        lines.append("## Findings")
        lines.append("")
        for i, f in enumerate(sorted_findings, 1):
            line_part = f" (line ~{f.line_hint})" if f.line_hint else ""
            lines.append(f"### {i}. {f.severity.emoji} {f.severity.value.title()} — {f.title}")
            lines.append("")
            lines.append(f"**Module:** `{f.module_fqn}` (`{f.relpath}`{line_part})  ")
            lines.append(f"**Category:** `{f.category}`")
            lines.append("")
            lines.append(f.description.strip())
            if f.code_snippet:
                lines.append("")
                lines.append("```move")
                lines.append(f.code_snippet.strip())
                lines.append("```")
            if f.recommendation:
                lines.append("")
                lines.append("**Recommendation:**")
                lines.append("")
                lines.append(f.recommendation.strip())
            lines.append("")
        return "\n".join(lines) + "\n"

    def write_markdown(self, path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.to_markdown(), encoding="utf-8")
        return out

    def write_json(self, path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.to_json(), encoding="utf-8")
        return out

    def gate_status(self, *, fail_at: Severity = Severity.HIGH) -> tuple[bool, str]:
        """Return (passes, reason) — useful for CI gates.

        Passes when no finding has severity at-or-above `fail_at`.
        """
        threshold = fail_at.order
        offenders = [f for f in self.findings if f.severity.order <= threshold]
        if offenders:
            return (
                False,
                f"{len(offenders)} finding(s) at or above {fail_at.value} severity",
            )
        return True, f"No findings at or above {fail_at.value} severity"
