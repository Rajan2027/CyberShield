# CyberShield Design System

Single source of truth for the interface. Read this before changing any page or component. Change it only when a design decision intentionally changes, and say why in the commit or changelog.

The frontend is vanilla HTML, CSS and JavaScript (`frontend/`), served by the backend under a strict CSP (no inline scripts, no inline styles, `script-src 'self'`). Everything below is implemented as CSS custom properties in `frontend/styles.css`; components must use the tokens, never raw values.

## 1. Product and direction

**Product.** CyberShield is a local workspace of nine security tools (password and hash analysis, a cryptography lab, a cryptographic-misuse code scanner, log analysis, network inspection, email analysis, traffic analysis, a CTF arena and a vulnerability lab) plus a control plane for agents. Users are students, security learners and practitioners who need to run a tool, read a result and understand it.

**Direction: technical workbench.** Calm and quiet like a lab notebook or an engineer's console: neutral paper background, one accent colour, dense but readable information, results and evidence in front, no marketing. It should feel precise and trustworthy, not decorative.

**What it must not look like.** Purple/blue gradients, gradient text, glow, glassmorphism, floating shapes, emoji headings, identical rounded cards for everything, invented statistics, fake dashboard screenshots, "revolutionary / seamless" copy.

## 2. Colour tokens

One background, one text colour, one accent. Status colours are reserved for status.

| Token | Light | Dark | Role |
|---|---|---|---|
| `--bg` | `#f6f5f0` | `#151b18` | Page background |
| `--paper` | `#ffffff` | `#202923` | Work surfaces (panels, inputs) |
| `--sunken` | `#eef0ea` | `#1a221d` | Wells: code, results, table headers |
| `--ink` | `#18211d` | `#edf3ee` | Primary text |
| `--muted` | `#59655e` | `#a8b5ab` | Secondary text (4.5:1 on `--bg` and `--paper`) |
| `--line` | `#d9dcd3` | `#344139` | Borders and dividers |
| `--accent` | `#0f6b58` | `#6fd3b0` | Links, primary buttons, current page, focus |
| `--accent-ink` | `#ffffff` | `#0c1713` | Text on accent |
| `--accent-soft` | `#e0f0e9` | `#244638` | Selected row, current nav item |
| `--ok` / `--warn` / `--bad` / `--info` | `#17724f` / `#8a5a0b` / `#b3382f` / `#2f4fb8` | lighter equivalents | Status only; always with a text label or icon |
| `--focus` | `#1d4ed8` | `#9ab8ff` | Focus ring (never removed) |

Rules: never convey status by colour alone; do not use the accent decoratively; no gradients except where they encode data (none today).

## 3. Typography

Two families, both system fonts so the app is fast, works offline and never falls back unpredictably:

- `--sans`: `system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`
- `--mono`: `ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace` (code, hashes, keys, logs, IDs only)

| Token | Size / line | Weight | Use |
|---|---|---|---|
| `--fs-page` | 32 / 1.2 | 650 | One per page (`h2`) |
| `--fs-h3` | 24 / 1.3 | 650 | Section heading |
| `--fs-h4` | 20 / 1.35 | 650 | Panel heading |
| `--fs-lead` | 18 / 1.6 | 400 | Page intro |
| `--fs-body` | 16 / 1.6 | 400 | Body, inputs, buttons, table cells |
| `--fs-meta` | 14 / 1.5 | 400/600 | Labels, captions, tags, secondary info. **Nothing is smaller than 14px.** |

Paragraph width is capped at 72ch. No ALL-CAPS headings; small uppercase is allowed only for short tags at `--fs-meta` with letter-spacing.

## 4. Spacing, grid, shape, depth

- Spacing scale (4px base): `--s1` 4, `--s2` 8, `--s3` 12, `--s4` 16, `--s5` 24, `--s6` 32, `--s7` 48, `--s8` 64.
- Page: sidebar 264px fixed; content max width 1120px; page padding `--s5` (`--s4` on mobile).
- Radius is graded by role: `--r-sm` 4px (controls, tags), `--r-md` 8px (panels, results), none for table rows. Not everything is a rounded card.
- Depth: `--shadow-0` none (default), `--shadow-1` `0 1px 2px rgba(24,33,29,.08)` (sticky bars), `--shadow-2` `0 12px 32px rgba(24,33,29,.16)` (dialogs, toasts). Borders separate surfaces before shadows do.

## 5. Components

Every interactive element has default, hover, focus-visible, active, disabled, and (where relevant) loading and error states.

- **Buttons.** Minimum 44×44px. Primary (`--accent` fill), secondary (border), quiet (text). One primary per view region. Labels name the action ("Analyze password", "Download certificate.pem"), never "Submit". Disabled buttons use `disabled` and reduced contrast plus `cursor:not-allowed`; busy buttons change their label ("Working…").
- **Forms.** Visible label above every control, never placeholder-only. Controls are 44px high, 16px text. Validation message sits under the field, says what is wrong and how to fix it, and is linked with `aria-describedby`. Required state is stated in text.
- **Navigation.** Sidebar with grouped links, current page marked with `aria-current="page"` and the accent-soft fill; each link is at least 44px high. Under 1024px the sidebar becomes a drawer opened by a labelled menu button.
- **Panels.** A bordered surface (`--paper`, `--line`, `--r-md`) for one task. Do not nest panels in panels. Content that is a list of records uses a table or list, not cards.
- **Tables and lists.** Header on `--sunken`, 1px row dividers, 16px cells, horizontal scroll inside the table wrapper on small screens (the page itself never scrolls sideways).
- **Results.** Output of a tool is a `--sunken` well with a status line first (what happened), the data next, and notes last. Copy and download are explicit buttons.
- **Status indicators.** Text label plus colour plus shape (for example "● Online", "▲ Warning"). Never colour alone.
- **Messages.** Success, warning and error use `role="status"` or `role="alert"`. Errors state what happened, why when known, and what to do next.
- **Toasts.** Bottom-right on desktop, bottom-full-width on mobile, auto-dismiss after 6s, pausable on hover and focus, `role="status"`.
- **Empty and loading states.** Every result area has an explicit empty state ("No result yet. Choose an input and run the tool.") and a loading state.
- **Icons.** One family (the existing symbol glyphs in navigation) used only where they add recognition; icon-only controls carry `aria-label`.

## 6. Motion

Motion explains state change only: 150ms ease-out for hover/focus colour changes and drawer slide. No looping, parallax or decorative animation. `prefers-reduced-motion: reduce` removes all transitions.

## 7. Responsive breakpoints

Mobile first. `≤ 640px` phone (single column, drawer navigation, full-width buttons), `≤ 1024px` tablet (drawer navigation, two-column grids collapse to one when a panel needs more than 420px), `> 1024px` desktop (fixed sidebar). Every page is checked at 390, 820 and 1440 px for horizontal overflow, wrapping, and 44px touch targets.

## 8. Accessibility (target: WCAG 2.2 AA)

Semantic landmarks (`header`, `nav`, `main`), one `h2` per page, logical heading order; keyboard reachable and operable everything; visible focus ring (`--focus`, 3px, 2px offset); text contrast 4.5:1 (large text 3:1); `aria-live` for results and errors; forms labelled; `lang` set; skip link to `main`; reduced motion respected; no fixed pixel layouts that break at 200% zoom.

## 9. Content rules

Say what the tool does and what input it needs. No invented numbers (counts come from the backend or from the page itself), no claims about features that are not implemented, no placeholder text, no "welcome" copy. Safety wording stays: scanning features are for systems you own or are authorised to assess.

## 10. Prohibited patterns

Gradient text or backgrounds; glow and neon; backdrop blur; decorative orbits, blobs and floating badges; fake product screenshots; emoji used as icons or bullets; three identical feature cards; statistics that are not computed; ALL-CAPS headlines; more than two font families; text under 14px; touch targets under 44px; inline `style` or `on*` handlers; `innerHTML` with untrusted data.

## 11. Verification

`backend/tests/test_design_rules.py` enforces the mechanical rules (no font size under 14px, no gradients/blur, tokens defined, no inline styles or handlers, one font stack per role). `tools/ui_audit.cjs` (Playwright) measures touch targets, overflow, console errors and contrast at the three breakpoints. Screenshots are reviewed by a person before a page is called done.
