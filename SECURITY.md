# Security policy

## Reporting a vulnerability
Report privately to the maintainers (do not open a public issue). Include the affected path, a minimal
reproduction and the impact. Expect an acknowledgement within 3 business days.

## Supported versions
Only the latest release receives security fixes.

## Deployment requirements
- Production (`CYBERSHIELD_ENV=production`) fails closed: it needs `CYBERSHIELD_AUTH_SECRET`,
  `CYBERSHIELD_AGENT_SIGNING_KEY`, PostgreSQL and migrations (`CYBERSHIELD_AUTO_CREATE_SCHEMA=0`).
- Terminate TLS in a reverse proxy; never expose the app directly.
- Set `CYBERSHIELD_BOOTSTRAP_TOKEN` for first-owner setup and `CYBERSHIELD_METRICS_TOKEN` to scrape `/metrics`.
- The VulnLab and CTF assets are intentionally vulnerable training material: never deploy them publicly.
- `netscan.scan` is disabled for agents until stronger authorization and sandboxing exist.
See docs/OPERATIONS.md and .env.example.
