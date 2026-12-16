# Accessibility

## What has been checked
- **Automated:** `tools/a11y_audit.cjs` runs axe-core (WCAG 2.0/2.1/2.2 A and AA rules plus best practices) on all 22 pages in light and dark themes, and the sign-in, forgot-password and two-factor QR screens were scanned the same way. Result on 2026-12-10: 0 violations. Run it with `AXE_PATH=/path/to/axe.min.js node tools/a11y_audit.cjs http://127.0.0.1:8765/` (install with `npm i axe-core`).
- **Keyboard:** the sign-in dialog now keeps focus inside itself (Tab wraps; the footer link and skip link are no longer reachable behind it), and focus moves to the main area after signing in instead of being lost on the page body. Focus rings are 3 px and visible.
- **Structure:** one skip link, one `main`, headings no longer skip levels, form fields and the two directory filters have names, the QR code is exposed as an image with a text alternative and the setup key is always shown as text.
- Earlier rounds: text at least 14 px, 44 px touch targets, no horizontal scroll at 390 px, `prefers-reduced-motion` respected (see the UI audit).

## What has not been checked
- **No screen reader (NVDA, JAWS, VoiceOver, TalkBack) has been used.** Automated rules find roughly a third of real problems. Live regions, dialog announcements and table navigation need a person with a screen reader.
- No test with browser zoom at 400%, Windows high-contrast mode, or voice control.
- Dynamically built result tables and charts were scanned only in their empty state.
- No external accessibility audit or VPAT.

## Suggested manual test (30 minutes)
With NVDA (Windows, free) in Edge or Firefox: open the sign-in screen and listen for the dialog title; sign in; reach each module from the menu using only the keyboard; run one analysis in each module and confirm the result is announced; open the Team panel and check the member table.
