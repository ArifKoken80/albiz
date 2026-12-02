"""YARA-X wrapper.

* ``include`` is disabled: a rule file must not be able to pull in arbitrary
  files from the host or the USB stick.
* Each scan has a timeout; a timeout is reported, not treated as "no match".
* Only rule identity and match offsets are kept, never matched file content.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import yara_x

from albiz.detection.rules import RuleSet


class RuleCompileError(Exception):
    pass


class YaraScanTimeout(Exception):
    pass


@dataclass(frozen=True)
class YaraMatch:
    rule: str
    namespace: str
    tags: tuple[str, ...]
    meta: dict[str, object] = field(default_factory=dict)
    offsets: tuple[int, ...] = ()

    @property
    def qualified_name(self) -> str:
        return f"{self.namespace}.{self.rule}"


class YaraEngine:
    def __init__(self, rule_set: RuleSet, timeout_s: int = 30) -> None:
        compiler = yara_x.Compiler()
        compiler.enable_includes(False)
        try:
            for src in rule_set.sources:
                compiler.new_namespace(src.namespace)
                compiler.add_source(src.text, origin=src.filename)
            self._rules = compiler.build()
        except yara_x.CompileError as exc:
            raise RuleCompileError(str(exc)) from exc
        self.rule_set = rule_set
        self.rule_count = sum(src.text.count("\nrule ") + src.text.startswith("rule ")
                              for src in rule_set.sources)  # fmt: skip
        self._timeout = timeout_s

    def _scanner(self) -> yara_x.Scanner:
        scanner = yara_x.Scanner(self._rules)
        scanner.set_timeout(self._timeout)
        scanner.max_matches_per_pattern(16)
        return scanner

    def scan_bytes(self, data: bytes) -> list[YaraMatch]:
        return self._convert(self._run(lambda s: s.scan(data)))

    def scan_file(self, path: Path) -> list[YaraMatch]:
        return self._convert(self._run(lambda s: s.scan_file(str(path))))

    def _run(self, fn: Callable[[yara_x.Scanner], yara_x.ScanResults]) -> yara_x.ScanResults:
        try:
            return fn(self._scanner())
        except yara_x.TimeoutError as exc:
            raise YaraScanTimeout(str(exc)) from exc

    @staticmethod
    def _convert(results: yara_x.ScanResults) -> list[YaraMatch]:
        out = []
        for r in results.matching_rules:
            offsets = tuple(m.offset for p in r.patterns for m in p.matches)[:16]
            out.append(YaraMatch(r.identifier, r.namespace, tuple(r.tags), dict(r.metadata),
                                 offsets))  # fmt: skip
        return out
