"""The plugin must not touch Qt when IDA has no GUI.

`ida_settings` imports PyQt5 at module scope. Outside the GUI, IDA's own PyQt5
compatibility shim answers that import by constructing a QMessageBox
(<IDA>/python/PyQt5/utils.py:119 confirm_decision), and a QWidget with no
QApplication calls qFatal() -- the whole IDA process dies with SIGABRT before
this plugin can decline. So the GUI check has to happen before the import, not
inside init().
"""

from __future__ import annotations

import ast
import importlib.util
import sys
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MAIN = REPO_ROOT / "main.py"
PACKAGE_INIT = REPO_ROOT / "ida_happy" / "__init__.py"

PLUGIN_SKIP = 0x0


def _load_main(monkeypatch, *, is_idaq: bool):
    """Execute main.py fresh against a fake idaapi with the given GUI state."""
    idaapi = types.ModuleType("idaapi")
    idaapi.is_idaq = lambda: is_idaq
    idaapi.PLUGIN_SKIP = PLUGIN_SKIP
    idaapi.plugin_t = type("FakePluginT", (), {})
    monkeypatch.setitem(sys.modules, "idaapi", idaapi)

    # A tripwire: if main.py imports the package headlessly we want a clear
    # failure here, not a real PyQt5 import.
    def _boom(*args, **kwargs):
        raise AssertionError("ida_settings imported without a GUI")

    settings = types.ModuleType("ida_settings")
    settings.get_current_plugin_setting = _boom
    settings.__getattr__ = _boom
    monkeypatch.setitem(sys.modules, "ida_settings", settings)

    for stale in [m for m in sys.modules if m == "main" or m.startswith("ida_happy")]:
        monkeypatch.delitem(sys.modules, stale, raising=False)

    spec = importlib.util.spec_from_file_location("main", MAIN)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "main", module)
    spec.loader.exec_module(module)
    return module


def test_plugin_entry_skips_when_there_is_no_gui(monkeypatch) -> None:
    module = _load_main(monkeypatch, is_idaq=False)

    assert module.PLUGIN_ENTRY() == PLUGIN_SKIP


def test_no_gui_means_the_package_is_never_imported(monkeypatch) -> None:
    _load_main(monkeypatch, is_idaq=False)

    assert "ida_happy" not in sys.modules


def test_main_checks_for_a_gui_before_importing_the_package() -> None:
    """The guard must precede the import textually, not just at call time."""
    tree = ast.parse(MAIN.read_text(encoding="utf-8"))
    lines = MAIN.read_text(encoding="utf-8").splitlines()

    package_imports = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("ida_happy")
    ]
    gui_checks = [i + 1 for i, line in enumerate(lines) if "is_idaq" in line]

    assert gui_checks, "main.py never checks is_idaq()"
    assert package_imports, "expected main.py to import ida_happy somewhere"
    assert min(gui_checks) < min(package_imports), (
        "is_idaq() check must come before `from ida_happy import ...`"
    )


def test_package_does_not_import_ida_settings_at_module_scope() -> None:
    """`get_current_plugin_setting` is only used inside init(); keep it there."""
    tree = ast.parse(PACKAGE_INIT.read_text(encoding="utf-8"))

    module_scope_imports = {
        (node.module or "")
        for node in tree.body
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for _ in [0]
        if isinstance(node, ast.ImportFrom)
    }

    assert "ida_settings" not in module_scope_imports
