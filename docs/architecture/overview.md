# CyberShield Hybrid Architecture

**Status:** Proposed target architecture, Phase 1 baseline  
**Version:** 1.0  
**Scope:** Multi-organization control plane plus customer-controlled execution agents

## 1. Product boundary

CyberShield is a security-analysis platform, not an autonomous exploitation framework. The control plane coordinates identities, organizations, agents, policies, jobs, findings and audit records. A customer-side agent executes approved analysis inside the customer's network and returns only policy-permitted results.

The control plane must not silently gain a general-purpose remote shell or arbitrary code execution path through the agent.

## 2. Trust zones

1. **Control-plane zone:** Internet-facing web/API services, identity integration, organization management, job scheduling and metadata storage.
2. **Customer zone:** Agent runtime, local tool adapters, customer data, local credentials and optional local result storage.
3. **Operator zone:** Human administrators and security analysts using managed identities and MFA.
4. **Build/release zone:** CI runners, dependency provenance, signing keys and release artifacts. Production signing keys are not stored in source control or ordinary CI variables.

The customer zone is treated as untrusted by the control plane; the control plane is treated as an untrusted command source by the agent until signatures, expiry, tenant binding and local policy are verified.

## 3. Communication model

- Agents initiate outbound TLS connections to the configured control-plane endpoint. No inbound listener is required on customer networks by default.
- Production agent identity uses per-agent certificates with mutual TLS, short-lived credentials where supported, rotation and revocation.
- Job envelopes are independently signed by a control-plane signing key. TLS alone is not sufficient authorization for a job.
- The agent verifies signature, issuer/key ID, organization and agent binding, expiry, replay/idempotency identifier, operation allow-list, target scope and local policy before execution.
- Results are authenticated, correlated to the job and minimized before upload.
- Initial transport should use HTTPS polling with bounded long-polling. A message broker or streaming transport can be introduced later without changing the signed job contract.

## 4. Control-plane services

| Service | Responsibilities | Must not do |
|---|---|---|
| Web/API | Dashboard and versioned API | Execute customer scans in request handlers |
| Identity | OIDC integration, MFA policy, session lifecycle | Store plaintext passwords |
| Organization | Tenant membership and role assignments | Trust tenant IDs supplied without authorization checks |
| Agent registry | Enrollment, status, capabilities, revocation | Treat an agent-reported capability as permission |
| Policy | Organization policy and approval requirements | Allow an agent to broaden its own policy |
| Job scheduler | Queue, lease, retry, expiry and cancellation | Dispatch unsigned or expired commands |
| Findings | Tenant-scoped normalized findings | Mix tenant data in shared queries |
| Audit | Append-only security event history | Permit ordinary users to edit audit records |
| Observability | Logs, metrics, traces and health | Log secrets, raw credentials or full sensitive payloads |

## 5. Customer-side agent

The agent is a separately deployable process with:

- A minimal service account and filesystem permissions.
- An explicit local configuration and organization/agent identity.
- An outbound-only communication loop by default.
- A signed-operation registry; no arbitrary module, shell, script or executable upload.
- Per-operation target allow-lists, resource limits, deadlines and concurrency limits.
- Local secret references; secret values are never sent to the control plane.
- Local spool encryption for queued results where persistence is enabled.
- Update verification, rollback protection and a documented uninstall procedure.
- A kill switch and local administrator pause/revoke control.

The agent must fail closed when it cannot verify a command or policy. A control-plane outage must not cause it to execute cached commands after their expiry.

## 6. Tool execution model

Existing tools are adapted behind typed tool adapters. Each adapter declares its input schema, required capability, target model, maximum runtime, output classification and whether network access is needed.

- LogSift, TrafficWatch, PhishNet and Crypto Misuse Detector can run locally against customer-provided files or local telemetry.
- NetScan requires explicit target authorization, target allow-lists, rate limits and an auditable approval record. It is disabled until the organization configures an approved scope.
- Password auditing must never collect or export plaintext credentials by default.
- CryptoLab and CTFSet are training capabilities and are disabled in production agent profiles unless explicitly enabled.
- VulnLab is a deliberately vulnerable training application. It must run in a separate isolated lab deployment, never in the control-plane process or a normal production agent.

## 7. Tenant and data isolation

Every persisted tenant-owned record carries an organization identifier. Authorization is enforced in the service layer and database access layer; frontend filtering is never considered a security boundary. Database access should use tenant-scoped repositories and, when PostgreSQL is adopted, row-level security as defense in depth.

Cross-tenant access tests are mandatory for every tenant-owned endpoint and background job. System-wide operators require a separate privileged role and audited just-in-time elevation.

## 8. Data flow and minimization

Default upload is metadata and normalized findings only. Raw PCAPs, emails, source archives, logs, credentials and full packet payloads remain local unless an administrator explicitly configures a documented upload policy. The UI must disclose the data class before enabling export.

Data classes:
- **D0 Public:** public product metadata and documentation.
- **D1 Internal:** inventory metadata and operational status.
- **D2 Sensitive:** findings, hostnames, internal IPs, usernames and security event metadata.
- **D3 Restricted:** raw logs, PCAPs, email bodies, source code, secrets and credentials.

D3 is local-only by default. Any exception requires an explicit organization policy, encryption in transit and at rest, retention, access controls and audit events.

## 9. Availability and failure behavior

- Job delivery is at-least-once; operations must be idempotent or use an execution ledger to prevent duplicate effects.
- Jobs have explicit issued-at and expiry timestamps, bounded leases and cancellation semantics.
- Retries use exponential backoff with jitter and a maximum attempt count.
- The agent stores a bounded local queue and never executes expired queued work.
- Control-plane failure must not disable local safety controls.
- Backpressure, queue depth, worker saturation and agent connectivity are observable.

## 10. Security baseline

- OIDC/OAuth 2.1 authorization-code flow with PKCE for human users; MFA enforced by the identity provider or supported authenticator.
- RBAC roles: Organization Owner, Security Administrator, Analyst, Auditor and Agent Identity. Permissions are action-specific and deny by default.
- Agent-to-control-plane mTLS plus signed job envelopes.
- TLS 1.2+ (TLS 1.3 preferred), modern cipher suites and certificate rotation.
- Secrets manager/KMS for signing keys, database credentials and encryption keys.
- Strict request size limits, schema validation, rate limits and abuse protection.
- Append-only audit events for login, membership, policy, agent, job, export and administrative actions.
- Dependency pinning, SBOM, vulnerability scanning, signed release artifacts and reproducible build practices.
- No production deployment with debug mode, wildcard CORS, default credentials or public training labs.

## 11. Deployment topology

A production deployment consists of a reverse proxy/WAF, stateless API replicas, identity provider, queue, worker pool, PostgreSQL, object storage for approved artifacts, secrets manager/KMS and observability stack. Customer agents run separately in customer-controlled environments. A single-node Compose profile is for development and evaluation only; it is not a high-availability reference deployment.

## 12. Migration strategy

The existing FastAPI application remains the legacy local workbench during migration. New control-plane and agent modules are introduced alongside it. Existing tool engines are wrapped behind adapter interfaces before moving execution out of HTTP request handlers. API behavior is preserved until replacement endpoints have tests and an explicit deprecation plan.
