"""Tiny wrapper around yara-python that compiles rules once and reports the
metadata each match carries (severity, description, score)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import yara


class YaraEngine:
    def __init__(self, rules_path: str | Path):
        self.path = Path(rules_path)
        self.rules: Optional[yara.Rules] = None
        self.compile_error: Optional[str] = None
        self._compile()

    def _compile(self) -> None:
        if not self.path.is_file():
            self.compile_error = f"YARA rules file not found: {self.path}"
            return
        try:
            self.rules = yara.compile(filepath=str(self.path))
        except yara.SyntaxError as e:
            self.compile_error = f"YARA syntax error: {e}"
        except Exception as e:  # pragma: no cover
            self.compile_error = f"YARA compile failed: {e}"

    def scan(self, file_path: str | Path) -> list[dict]:
        if self.rules is None:
            return []
        try:
            matches = self.rules.match(str(file_path), timeout=10)
        except yara.Error as e:
            return [{"rule": "_engine_error", "meta": {"error": str(e)}, "tags": [], "strings": []}]

        results: list[dict] = []
        for m in matches:
            meta = dict(m.meta) if m.meta else {}
            # Capture up to a few matched string identifiers for explanation.
            sample: list[str] = []
            try:
                for s in m.strings[:5]:
                    ident = getattr(s, "identifier", None)
                    if ident:
                        sample.append(ident)
            except Exception:
                pass
            results.append({
                "rule": m.rule,
                "namespace": getattr(m, "namespace", "default"),
                "tags": list(m.tags) if m.tags else [],
                "meta": meta,
                "matched_strings": sample,
            })
        return results
