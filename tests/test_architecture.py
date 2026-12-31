"""AST-enforced Clean Architecture boundary verification for memorylint."""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "memorylint"


def _imported_modules(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_domain_has_zero_outer_layer_imports() -> None:
    forbidden = ("memorylint.application", "memorylint.infrastructure", "memorylint.interfaces")
    for py_file in (SRC_ROOT / "domain").rglob("*.py"):
        imports = _imported_modules(py_file)
        for mod in imports:
            assert not mod.startswith(forbidden), f"{py_file.name} illegally imports {mod}"


def test_application_does_not_import_infrastructure_or_interfaces() -> None:
    forbidden = ("memorylint.infrastructure", "memorylint.interfaces")
    for py_file in (SRC_ROOT / "application").rglob("*.py"):
        imports = _imported_modules(py_file)
        for mod in imports:
            assert not mod.startswith(forbidden), f"{py_file.name} illegally imports {mod}"


def test_infrastructure_does_not_import_application_or_interfaces() -> None:
    forbidden = ("memorylint.application", "memorylint.interfaces")
    for py_file in (SRC_ROOT / "infrastructure").rglob("*.py"):
        imports = _imported_modules(py_file)
        for mod in imports:
            assert not mod.startswith(forbidden), f"{py_file.name} illegally imports {mod}"
