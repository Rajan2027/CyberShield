"""The legal files must be finished and must travel with the Windows build."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_license_and_notice_have_a_named_holder_and_no_placeholders():
    for name in ("LICENSE", "NOTICE"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "[COPYRIGHT HOLDER" not in text and "replace with" not in text, name
        assert "Copyright (c) 2026 " in text, name


def test_lgpl_text_for_psycopg_is_in_the_repository():
    text = (ROOT / "licenses" / "psycopg-LGPL-3.0.txt").read_text(encoding="utf-8")
    assert "GNU LESSER GENERAL PUBLIC LICENSE" in text and "Version 3, 29 June 2007" in text


def test_windows_build_ships_the_license_files():
    for name in ("build_desktop_windows.bat", ".github/workflows/desktop-windows.yml"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for needed in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "licenses"):
            assert needed in text, (name, needed)


def test_readme_and_legal_page_name_the_holder_and_no_longer_tell_you_to_fill_a_placeholder():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Replace the `[COPYRIGHT HOLDER" not in readme
    html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    assert "copyright 2026 Rajan Kumar" in html
