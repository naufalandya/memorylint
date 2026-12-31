"""Auto-detecting registry for persistent agent memory parsers."""

from __future__ import annotations

from pathlib import Path

from memorylint.domain.models import MemoryRecord
from memorylint.domain.ports import MemoryStoreParser
from memorylint.infrastructure.parsers.jsonl_store import JsonlStoreParser
from memorylint.infrastructure.parsers.mem0_json import Mem0JsonParser
from memorylint.infrastructure.parsers.rules_md import RulesMarkdownParser
from memorylint.infrastructure.parsers.sqlite_store import SqliteStoreParser
from memorylint.infrastructure.parsers.zep_json import ZepJsonParser

_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        "dist",
        "build",
    }
)


class ParserRegistry:
    def __init__(self, parsers: list[MemoryStoreParser] | None = None) -> None:
        self._parsers: list[MemoryStoreParser] = list(parsers or [])

    def register(self, parser: MemoryStoreParser) -> None:
        self._parsers.append(parser)

    def resolve(self, path: Path) -> MemoryStoreParser | None:
        for parser in self._parsers:
            if parser.can_parse(path):
                return parser
        return None

    def parse_file(self, path: Path) -> tuple[str | None, list[MemoryRecord]]:
        parser = self.resolve(path)
        if parser is None:
            return None, []
        return parser.format_name, parser.parse(path)

    def discover_files(self, target: Path) -> list[Path]:
        if target.is_file():
            return [target]
        found: list[Path] = []
        for item in sorted(target.rglob("*")):
            if not item.is_file():
                continue
            if any(part in _IGNORED_DIRS for part in item.parts):
                continue
            if self.resolve(item) is not None:
                found.append(item)
        return found


def default_parser_registry() -> ParserRegistry:
    # Order matters: Zep JSON checked before generic Mem0 JSON
    return ParserRegistry(
        [
            ZepJsonParser(),
            Mem0JsonParser(),
            JsonlStoreParser(),
            SqliteStoreParser(),
            RulesMarkdownParser(),
        ]
    )
