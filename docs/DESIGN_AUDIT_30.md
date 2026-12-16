# Audit against the 30 "vibe-coded" patterns

Scope: every page of the frontend (16 views), `frontend/styles.css`, `index.html`, the five JS files. Status is as of Round 10. "Fixed" means changed in this round; "Clean" means not present when audited.

| # | Pattern | Status | Evidence / where |
|---|---|---|---|
| 1 | Harsh gradients | Clean | No gradient in CSS (enforced by `test_design_rules.py`). |
| 2 | Lucide icons | Fixed | Unicode glyph icons replaced by a custom 24px stroke SVG sprite, 20 symbols drawn for this product (`index.html` sprite, `.icon` in CSS). |
| 3 | Pure white background | Fixed | Surfaces are `#f1efe8` / `#faf9f5` / `#e8e8df`; dark theme uses tinted greys. Test blocks `#ffffff` surfaces. |
| 4 | Rainbow colours | Fixed | Removed five per-tool icon colours (`c-blue`, `c-purple` ...). One accent plus status colours (ok, warn, bad, info) used only for state. |
| 5 | Drop shadows | Fixed | All `box-shadow` removed; depth is borders and tone. |
| 6 | Three cards in a row | Fixed | Overview, All engines, CTF and Vulnerability pages are ruled lists, not card grids. |
| 7 | Emojis | Clean / Fixed | No emoji. Decorative glyphs (arrows, ⚑, ⚠) replaced by SVG or text. |
| 8 | Liquid glass | Clean | No blur or translucency (test). |
| 9 | Em dashes | Fixed | Removed from interface text and placeholders (test over HTML and JS). Docs outside the UI may still use them. |
| 10 | Inter / Geist / Space Grotesk | Clean | System UI stack plus system monospace; no web fonts loaded. |
| 11 | Coloured left stripe | Fixed | Removed from banners, notices, result errors, cards, remediation notes, nav and library selection (test). Active items use inverted fill. |
| 12 | Fake testimonials | Clean | None. |
| 13 | Bento grids | Fixed | See 6. Two-column layouts remain only for paired help/settings panels. |
| 14 | Terminal window | Clean | Fake console removed in Round 8. Code-like areas are real inputs and results. |
| 15 | "Not X, it's Y" copy | Clean | Searched; none. |
| 16 | Checkmark bullets | Clean | Plain lists and numbered steps. |
| 17 | Three pricing tiers | Clean | No pricing; not a commercial site. |
| 18 | No real product demo | Clean | No marketing page. The Overview shows the live backend state; every tool page is the working tool. |
| 19 | Soft corner radius everywhere | Fixed | Radius scale 2 / 4 / 6 px: tags 2, controls 4, panels 6, tables and lists 0. |
| 20 | Purple and black | Clean | Green accent on warm neutral. |
| 21 | No skeleton loaders | Fixed | Result areas show a skeleton and `aria-busy` while an action runs; the Lab technique list shows one while loading. Verified in a browser with a delayed request. |
| 22 | Radial orbs | Clean | Removed in Round 8. |
| 23 | Dot grids | Clean | None. |
| 24 | Sparkle icons | Clean | None. |
| 25 | Animated arrows | Fixed | Decorative arrows removed; only the skeleton pulse animates, and reduced motion disables it. |
| 26 | No Terms of Service | Fixed (limited) | New "Privacy and terms" page with usage conditions. It states conditions the product enforces; the licence is left to the owner. Not legal advice; have counsel review before distributing to others. |
| 27 | No Privacy Policy | Fixed (limited) | Same page: describes actual processing, connections the tools make, storage, deletion. Written from the code (no third-party resources under the CSP, local SQLite, PBKDF2 hashes, temp files). Not a compliance claim. |
| 28 | Hover animations | Clean | Hover changes background colour only. |
| 29 | Neon colours | Clean | Muted palette; contrast of 14 token pairs tested at 4.5:1. |
| 30 | Basic pastel palette | Partly open | Status tints (`ok-soft`, `warn-soft`, ...) are pale by design so text stays readable. Surfaces and navigation are not pastel. |

Other defects found and fixed during the audit
- CTF Arena showed raw Markdown (`**`, backticks) in challenge descriptions; now cleaned and truncated at a word boundary.
- The red "Safety restriction" notice on the Vulnerability Lab page rendered with blue fill; now uses the danger tokens.
- Vulnerability Lab lists "Lab disabled by default" on every row; left as is because it comes from the backend catalog.

Not covered: no screen-reader pass, no automated contrast measurement of rendered pixels, Windows exe not tested here.
