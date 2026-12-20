# PyInstaller spec: `pyinstaller desktop/cybershield.spec --noconfirm` (run from the project root).
# Backend sources are shipped as plain data next to the interpreter so the vendored tools keep their
# sys.path-based imports; third-party packages are collected explicitly because they are imported dynamically.
from pathlib import Path
from PyInstaller.utils.hooks import collect_all

root = Path(SPECPATH).parent
datas, binaries, hidden = [], [], ["webview", "backend.stego_forensics.runner", "backend.stego_forensics.analyze"]
for pkg in ["fastapi", "starlette", "pydantic", "pydantic_core", "uvicorn", "sqlalchemy", "alembic", "mako",
            "cryptography", "bcrypt", "PIL", "multipart", "python_multipart", "psycopg", "dotenv", "keyring", "httpx", "anyio", "h11", "click",
            "tree_sitter", "tree_sitter_java", "tree_sitter_javascript", "tree_sitter_typescript", "segno"]:
    try:
        d, b, h = collect_all(pkg)
        datas += d; binaries += b; hidden += h
    except Exception:
        pass
import sys
# The vendored tools are shipped as data, so PyInstaller cannot see which stdlib modules they use: include them all.
_skip = {"tkinter", "turtle", "turtledemo", "idlelib", "test", "lib2to3", "ensurepip", "pydoc_data", "antigravity", "this"}
from PyInstaller.utils.hooks import collect_submodules
for m in sorted(sys.stdlib_module_names):
    if m.startswith("_") or m in _skip:
        continue
    hidden.append(m)
    try:
        hidden += [x for x in collect_submodules(m) if not x.split(".")[0] in _skip and "test" not in x.split(".")]
    except Exception:
        pass
datas += [(str(root / "backend"), "backend"), (str(root / "frontend"), "frontend"), (str(root / "alembic.ini"), ".")]
a = Analysis([str(root / "desktop" / "cybershield_desktop.py")], pathex=[str(root)], binaries=binaries, datas=datas,
             hiddenimports=hidden, excludes=["tkinter", "pytest"])
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="CyberShield", console=False, icon=str(root / "desktop" / "cybershield.ico"))
coll = COLLECT(exe, a.binaries, a.datas, name="CyberShield")
