"""Move source-tree scanner.

Walks a Sui Move project directory, parses Move.toml, indexes every .move
module file, and emits structured ModuleSource objects ready to be sent to
an LLM auditor.

Move project layout we expect (per Sui CLI convention):
    project/
        Move.toml                  # required, contains [package], [dependencies]
        sources/                   # all *.move files live here
            module_a.move
            module_b.move
        tests/                     # optional, *.move test modules
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

# Tomllib is stdlib >=3.11
try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - py3.10 fallback
    import tomli as tomllib  # type: ignore[no-redef]


_MODULE_RE = re.compile(r"\bmodule\s+([A-Za-z_][\w]*::)?([A-Za-z_][\w]*)\s*\{")
_PUBLIC_FN_RE = re.compile(r"\bpublic(?:\s*\([^)]*\))?\s+(?:entry\s+)?fun\s+([A-Za-z_][\w]*)")
_ENTRY_FN_RE = re.compile(r"\bentry\s+fun\s+([A-Za-z_][\w]*)")
_STRUCT_RE = re.compile(r"\bstruct\s+([A-Za-z_][\w]*)\s*(?:has\s+([^{]+))?\s*\{")


@dataclass
class ModuleSource:
    """A single .move file with cheap pre-parsed metadata.

    The metadata fields are *hints* for the auditor — the LLM still gets
    the full source. They exist so the report can group findings by module
    and so cost-aware batching can prioritize entry-heavy modules.
    """

    path: Path
    relpath: str
    package_name: str
    module_name: str
    source: str
    line_count: int
    public_functions: list[str] = field(default_factory=list)
    entry_functions: list[str] = field(default_factory=list)
    structs: list[tuple[str, str]] = field(default_factory=list)  # (name, abilities)

    @property
    def fqn(self) -> str:
        return f"{self.package_name}::{self.module_name}"

    @property
    def has_entry_points(self) -> bool:
        return bool(self.entry_functions) or any(
            "entry" in self.source.split(f"fun {fn}", 1)[0][-40:]
            for fn in self.public_functions
        )

    def estimated_tokens(self) -> int:
        """Rough token estimate (chars/4) for batching decisions."""
        return max(1, len(self.source) // 4)


@dataclass
class ProjectScan:
    """Result of scanning a Move project root."""

    root: Path
    package_name: str
    package_version: str
    dependencies: dict[str, str]
    modules: list[ModuleSource]

    @property
    def total_lines(self) -> int:
        return sum(m.line_count for m in self.modules)

    @property
    def total_tokens(self) -> int:
        return sum(m.estimated_tokens() for m in self.modules)


class MoveScanner:
    """Walks a Move project directory and returns a ProjectScan."""

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        if not self.root.exists():
            raise FileNotFoundError(f"Project root does not exist: {self.root}")

    def scan(self, *, include_tests: bool = False) -> ProjectScan:
        manifest_path = self.root / "Move.toml"
        if not manifest_path.exists():
            raise FileNotFoundError(
                f"No Move.toml at {manifest_path}. Is this a Move project?"
            )

        with manifest_path.open("rb") as f:
            manifest = tomllib.load(f)
        package = manifest.get("package", {})
        package_name = package.get("name", self.root.name)
        package_version = package.get("version", "0.0.0")
        dependencies = {
            k: (v.get("git", str(v)) if isinstance(v, dict) else str(v))
            for k, v in manifest.get("dependencies", {}).items()
        }

        sources_dir = self.root / "sources"
        candidates: list[Path] = []
        if sources_dir.exists():
            candidates.extend(sources_dir.rglob("*.move"))
        if include_tests:
            tests_dir = self.root / "tests"
            if tests_dir.exists():
                candidates.extend(tests_dir.rglob("*.move"))

        modules: list[ModuleSource] = []
        for path in sorted(candidates):
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                # Skip unreadable files but record their existence.
                # The LLM can't audit what we can't read.
                print(f"[warn] could not read {path}: {e}")
                continue

            module_name = self._extract_module_name(source) or path.stem
            public_fns = list(dict.fromkeys(_PUBLIC_FN_RE.findall(source)))
            entry_fns = list(dict.fromkeys(_ENTRY_FN_RE.findall(source)))
            structs = [
                (m.group(1), (m.group(2) or "").strip())
                for m in _STRUCT_RE.finditer(source)
            ]

            modules.append(
                ModuleSource(
                    path=path,
                    relpath=str(path.relative_to(self.root)),
                    package_name=package_name,
                    module_name=module_name,
                    source=source,
                    line_count=source.count("\n") + 1,
                    public_functions=public_fns,
                    entry_functions=entry_fns,
                    structs=structs,
                )
            )

        return ProjectScan(
            root=self.root,
            package_name=package_name,
            package_version=package_version,
            dependencies=dependencies,
            modules=modules,
        )

    @staticmethod
    def _extract_module_name(source: str) -> str | None:
        m = _MODULE_RE.search(source)
        if not m:
            return None
        return m.group(2)

    def iter_modules(self, *, include_tests: bool = False) -> Iterable[ModuleSource]:
        return iter(self.scan(include_tests=include_tests).modules)
