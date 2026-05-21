"""Test report rendering and severity logic — runs without network."""

from __future__ import annotations

import json

from movesentry.report import Finding, Report, Severity


def make_report() -> Report:
    r = Report.new(project_name="demo", project_version="0.1.0", model_used="gpt-4o-mini")
    r.modules_scanned = 2
    r.total_lines = 120
    r.elapsed_seconds = 4.2
    r.add_finding(
        Finding(
            title="Missing capability check on entry function",
            severity=Severity.CRITICAL,
            module_fqn="demo::vault",
            relpath="sources/vault.move",
            description="The entry function `withdraw_all` does not require a capability...",
            line_hint=42,
            code_snippet="public entry fun withdraw_all(vault: &mut Vault, ctx: &mut TxContext) { ... }",
            recommendation="Add a `cap: &AdminCap` parameter and assert `vault.cap_id == object::id(cap)`.",
            category="access-control",
        )
    )
    r.add_finding(
        Finding(
            title="Magic number 18 in scaling math",
            severity=Severity.LOW,
            module_fqn="demo::math_utils",
            relpath="sources/math_utils.move",
            description="The constant 18 is used in two places...",
            category="general",
        )
    )
    return r


def test_severity_ordering():
    sevs = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    assert [s.order for s in sevs] == [0, 1, 2, 3, 4]


def test_summary_counts():
    r = make_report()
    counts = r.summary_counts()
    assert counts["critical"] == 1
    assert counts["low"] == 1
    assert counts["high"] == 0


def test_to_json_roundtrip():
    r = make_report()
    payload = json.loads(r.to_json())
    assert payload["project_name"] == "demo"
    assert payload["summary"]["critical"] == 1
    assert len(payload["findings"]) == 2
    assert payload["findings"][0]["severity"] == "critical"


def test_markdown_renders_severity_emoji():
    r = make_report()
    md = r.to_markdown()
    assert "🔴" in md
    assert "🔵" in md
    # Critical finding ranks before low finding.
    assert md.index("Critical — Missing") < md.index("Low — Magic number")
    # Recommendation block emitted.
    assert "Recommendation" in md


def test_gate_status_high_threshold_fails_on_critical():
    r = make_report()
    passes, reason = r.gate_status(fail_at=Severity.HIGH)
    assert not passes
    assert "high" in reason


def test_gate_status_critical_threshold_passes_when_only_low():
    r = Report.new("demo", "0.1.0", "gpt-4o-mini")
    r.add_finding(
        Finding(
            title="x", severity=Severity.LOW, module_fqn="d::m",
            relpath="sources/m.move", description="...",
        )
    )
    passes, reason = r.gate_status(fail_at=Severity.CRITICAL)
    assert passes
    assert "critical" in reason


def test_finding_from_dict_lowercases_severity():
    f = Finding.from_dict(
        {
            "title": "x", "severity": "HIGH", "module_fqn": "a::b",
            "relpath": "sources/b.move", "description": "...",
        }
    )
    assert f.severity == Severity.HIGH


def test_empty_report_renders_clean_message():
    r = Report.new("clean", "0.0.0", "gpt-4o-mini")
    md = r.to_markdown()
    assert "No findings recorded" in md


if __name__ == "__main__":
    # Tiny test runner so the script works without pytest installed.
    failures = 0
    tests = [v for k, v in dict(globals()).items() if k.startswith("test_") and callable(v)]
    for t in tests:
        try:
            t()
            print(f"PASS {t.__name__}")
        except AssertionError as e:
            failures += 1
            print(f"FAIL {t.__name__}: {e}")
    if failures:
        raise SystemExit(1)
    print(f"\n{len(tests)} tests passed.")
