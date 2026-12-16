# Operations notes

- **Metrics:** `GET /metrics` (Prometheus text). Open in development; in production send
  `Authorization: Bearer $CYBERSHIELD_METRICS_TOKEN`, otherwise the endpoint answers 404. Counters are per
  process: scrape every worker, or run one worker per container. Labels use route templates only.
- **Tracing:** a well-formed `X-Request-ID` (8-64 chars of `[A-Za-z0-9._-]`) is propagated, anything else is
  replaced. A W3C `traceparent` header's trace id is written to the access log as `trace_id`.
- **Access log:** logger `cybershield.access`, one JSON object per line on stderr; no query strings or bodies.
- **Login throttle:** stored in `cs_login_failures` (hashed keys), so it survives restarts and is shared by workers.
  Tune with `CYBERSHIELD_LOGIN_MAX_FAILURES` / `CYBERSHIELD_LOGIN_WINDOW_SECONDS`.
- **Job expiry:** `cs_agent_jobs.expires_at` (indexed). Unclaimed jobs past expiry become `expired`; a result
  arriving more than 300 s after expiry is refused with 409.
- **Migrations:** `alembic -c alembic.ini upgrade head`; CI also runs `alembic check` to catch model/migration drift.
