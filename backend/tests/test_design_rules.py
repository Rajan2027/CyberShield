"""Mechanical checks for the rules in DESIGN_SYSTEM.md. Visual review and measured touch targets live in tools/ui_audit.cjs."""
import re
from pathlib import Path

FRONT = Path(__file__).resolve().parents[2] / "frontend"
CSS = (FRONT / "styles.css").read_text(encoding="utf-8")
HTML = (FRONT / "index.html").read_text(encoding="utf-8")
JS = {p.name: p.read_text(encoding="utf-8") for p in FRONT.glob("*.js")}


def test_no_gradients_blur_or_glow():
    assert not re.search(r"gradient\(|backdrop-filter|filter:\s*blur|text-shadow", CSS)


def test_no_font_size_below_14px():
    for m in re.finditer(r"font-size:\s*([\d.]+)(px|rem)", CSS):
        value = float(m.group(1)) * (16 if m.group(2) == "rem" else 1)
        assert value >= 14, m.group(0)
    for m in re.finditer(r"font:\s*[^;]*?([\d.]+)(px|rem)", CSS):
        value = float(m.group(1)) * (16 if m.group(2) == "rem" else 1)
        assert value >= 14 or "var(" in m.group(0), m.group(0)


def test_tokens_defined_and_colours_only_in_root():
    for token in ("--bg", "--paper", "--ink", "--muted", "--accent", "--focus", "--fs-body", "--target"):
        assert re.search(rf"{re.escape(token)}\s*:", CSS), token
    outside = re.sub(r":root\s*{.*?}|body\.theme-dark\s*{.*?}", "", CSS, flags=re.S)
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", outside), "raw hex colour outside the token blocks"


def test_at_most_two_font_stacks():
    stacks = set(re.findall(r"--(sans|mono)\s*:", CSS))
    assert stacks == {"sans", "mono"}
    assert not re.search(r"font-family:[ ]*(?!var\()[^\s]", CSS)
    assert "@import" not in CSS and "fonts.googleapis" not in HTML


def test_focus_and_reduced_motion_rules_exist():
    assert ":focus-visible" in CSS
    assert "prefers-reduced-motion: reduce" in CSS
    assert not re.search(r"outline:\s*(none|0)", CSS)


def test_touch_target_token_is_44px():
    assert re.search(r"--target:\s*44px", CSS)


def test_html_has_no_inline_styles_or_handlers():
    assert not re.search(r"\sstyle=|\son[a-z]+=", HTML)
    assert "<script>" not in HTML


def test_js_does_not_use_inner_html_or_inline_styles():
    for name, text in JS.items():
        assert "innerHTML" not in text, name
        assert "insertAdjacentHTML" not in text, name
        assert "style.background" not in text, name


def test_semantic_landmarks_and_skip_link():
    for needle in ('class="skip-link"', "<main", "<nav", "<header", 'lang="en"', 'name="viewport"'):
        assert needle in HTML, needle


def test_overview_has_no_invented_numbers():
    ov = HTML[HTML.index('<section id="overview"'):HTML.index("</section>\n", HTML.index('id="ov-learn"'))]
    assert not re.search(r"\b100%|\b\d+\+|testimonial|revolution|seamless", ov, re.I)
    assert "v1.0.1" not in HTML


def _lum(h):
    h = h.lstrip("#")
    c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [x / 12.92 if x <= .03928 else ((x + .055) / 1.055) ** 2.4 for x in c]
    return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]


def _ratio(a, b):
    hi, lo = sorted([_lum(a), _lum(b)], reverse=True)
    return (hi + .05) / (lo + .05)


def test_token_text_pairs_meet_aa_contrast():
    def tokens(block):
        return dict(re.findall(r"--([a-z-]+):\s*(#[0-9a-fA-F]{6})", block))
    light = tokens(re.search(r":root\s*{(.*?)}", CSS, re.S).group(1))
    dark = {**light, **tokens(re.search(r"body\.theme-dark\s*{(.*?)}", CSS, re.S).group(1))}
    pairs = [("ink", "bg"), ("ink", "paper"), ("muted", "bg"), ("muted", "paper"), ("muted", "sunken"), ("accent", "bg"),
             ("accent", "paper"), ("accent", "accent-soft"), ("accent-ink", "accent"), ("ok", "ok-soft"), ("warn", "warn-soft"),
             ("bad", "bad-soft"), ("info", "info-soft"), ("bad", "paper")]
    for theme in (light, dark):
        for fg, bg in pairs:
            assert _ratio(theme[fg], theme[bg]) >= 4.5, (fg, bg)


def test_no_decorative_side_stripes_or_shadows():
    assert not re.search(r"border-left(-width)?:\s*[2-9]px", CSS)
    assert not re.search(r"inset\s+\d+px\s+0\s+0", CSS)
    assert "box-shadow" not in CSS


def test_no_pure_white_surfaces():
    surfaces = re.findall(r"--(?:bg|paper|sunken):\s*(#[0-9a-fA-F]{6})", CSS)
    assert surfaces and all(s.lower() != "#ffffff" for s in surfaces)


def test_icons_are_a_custom_svg_sprite_not_glyphs_or_emoji():
    assert HTML.count('<symbol id="i-') >= 15
    assert not re.search(r"[\u2190-\u21ff\u2300-\u23ff\u25a0-\u27bf\u2b00-\u2bff\U0001F000-\U0001FAFF]", HTML)


def test_no_em_dashes_in_interface_text():
    for name, text in [("index.html", HTML), *JS.items()]:
        assert "\u2014" not in text, name


def test_legal_pages_and_loading_state_exist():
    assert 'id="legal"' in HTML and "Privacy" in HTML and "Terms of use" in HTML
    assert ".skeleton-line" in CSS and "function skeleton" in JS["app.js"]


def test_html_ids_are_unique():
    from collections import Counter

    dupes = [i for i, n in Counter(re.findall(r'\bid="([^"]+)"', HTML)).items() if n > 1]
    assert not dupes, dupes
