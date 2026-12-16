# CyberShield control-plane identity package

Phase 2 adds initial identity, organization membership, role checks, revocable access sessions and audit events.

## Endpoints

- `GET /api/setup/status` — tells whether the one-time bootstrap is required.
- `POST /api/setup/bootstrap` — creates the first owner and organization. It returns HTTP 409 after any user exists. There is no public registration endpoint.
- `POST /api/auth/login` — issues a 15-minute bearer access token and server-side session.
- `POST /api/auth/logout` — revokes the current session.
- `GET /api/auth/me` — returns the authenticated principal and memberships.
- `GET/POST /api/organizations` — list memberships / create an organization for the current user.
- `GET /api/organizations/{id}/members` — owner/admin only.
- `GET /api/organizations/{id}/audit-events` — owner/admin/analyst only.

Organization-scoped routes require `X-Organization-ID`; membership is checked server-side. Unauthorized and nonexistent organization IDs return the same 404 response. Roles are `owner`, `admin`, `analyst`, and `viewer`.

## Configuration

- `CYBERSHIELD_DATABASE_URL` defaults to `sqlite:///./data/cybershield.db` for local development. Use a PostgreSQL URL for production, e.g. `postgresql+psycopg://...`.
- `CYBERSHIELD_AUTH_SECRET` must be a random secret of at least 32 characters in production.
- `CYBERSHIELD_ENV=production` activates the production secret check.

## Security and current limitations

- Passwords use PBKDF2-HMAC-SHA256 (600,000 iterations) with a unique 16-byte salt.
- Access tokens are HS256 signed, 15 minutes, issuer/audience checked, and backed by revocable server-side sessions.
- The first account is created through a one-time bootstrap. No self-registration or invitation endpoint is exposed yet.
- There is not yet a distributed login rate limiter, MFA, password reset, email verification, refresh-token rotation, external IdP/OIDC, or formal migration runner. Do not expose the service publicly until these are implemented and deployment secrets, TLS, proxy trust, backups and database migrations are configured.
- SQLAlchemy `create_all` is used only to make local development bootstrapping straightforward. Production rollout requires Alembic migrations and a controlled schema migration process.
- Audit records are append-only at the application layer, not cryptographically tamper-evident. Restrict database access and forward events to protected external storage in production.

## Schema migrations

Development uses `create_all` by default for a disposable local database. Production disables automatic schema creation. Apply the checked-in migration before starting the service:

```bash
python -m alembic -c alembic.ini upgrade head
python -m alembic -c alembic.ini current
```

To generate future revisions, update the SQLAlchemy models, then run `python -m alembic -c alembic.ini revision --autogenerate -m "describe change"`. Review generated SQL before deployment; autogenerate is a draft, not a substitute for migration review.

## Customer-side agents (Phase 3)

- `POST /api/organizations/{organization_id}/agents/enrollment-tokens` — owner/admin creates a 5–60 minute one-time enrollment token. The raw token is returned once; only its SHA-256 hash is stored.
- `POST /api/agents/enroll` — agent registers a base64url Ed25519 public key using the one-time token. The private key remains with the customer.
- `GET /api/organizations/{organization_id}/agents` — owner/admin/analyst lists tenant agents.
- `POST /api/agents/{agent_id}/heartbeat` — verifies an Ed25519 signature, 60-second timestamp window and unique nonce; replay attempts are rejected.
- `POST /api/organizations/{organization_id}/agents/{agent_id}/revoke` — owner/admin revokes an agent.
- `GET /api/agents/signing-key` — publishes the Ed25519 public key used to verify control-plane job signatures.
- `POST /api/organizations/{organization_id}/agents/{agent_id}/jobs` — owner/admin/analyst issues a signed, expiring, agent- and tenant-bound typed job envelope.

Set `CYBERSHIELD_AGENT_SIGNING_KEY` in production to a base64url-encoded 32-byte Ed25519 private key held by a secret manager. The local development key is derived from the development auth secret and is not suitable for production. Never place the private key in source control or send it to an agent.

The agent-side `backend.agent.protocol.verify_signed_job` verifies the Ed25519 signature, agent/tenant binding, expiry, payload size and local capability schema. `backend.agent.policy` has no shell or arbitrary-code capability; network scan jobs require explicit private/loopback IP targets and an authorization reference.

**Not yet implemented:** an always-running agent daemon, secure private-key storage/rotation, mutual TLS certificate issuance/rotation, outbound job polling, worker isolation, job execution handlers, job result ingestion, and agent software auto-update. This phase implements enrollment and signed protocol primitives, not a complete remotely managed endpoint agent. Production transport must use HTTPS with a trusted certificate; application-layer signatures do not replace TLS or mutual TLS.
