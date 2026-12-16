# CyberShield Hybrid Threat Model

**Status:** Initial STRIDE baseline; must be reviewed before production use.

## Assets

Human identities and sessions; organization membership; agent private keys; job-signing keys; customer data; raw evidence; findings; policies; target authorization records; audit events; database backups; release artifacts.

## Security principals

Organization users, organization administrators, platform operators, customer agents, control-plane services, CI/release automation and external attackers.

## Trust boundaries

Browser to API; API to identity provider; control plane to database/queue/object storage; control plane to customer agent; agent to local tools and customer network; CI to artifact registry; platform operator to tenant data.

## High-priority threats and controls

| Threat | Example | Required controls |
|---|---|---|
| Spoofing | Stolen agent credential impersonates a customer agent | Per-agent mTLS identity, revocation, rotation, anomaly detection |
| Tampering | Attacker changes a queued job or result | Signed canonical job envelope, authenticated result, immutable audit trail |
| Repudiation | Operator denies changing scan scope | Actor-attributed append-only audit events and trusted timestamps |
| Information disclosure | Tenant A retrieves Tenant B findings | Tenant-scoped authorization, database RLS, negative cross-tenant tests |
| Denial of service | Oversized PCAP or scan floods worker pool | Upload caps, quotas, bounded concurrency, queue backpressure, timeouts |
| Elevation of privilege | Analyst assigns self Owner role | Server-side permission checks, separation of duties, audited admin workflow |
| Replay | Old scan job is resent | Expiry, unique job ID, execution ledger and bounded replay cache |
| Malicious update | Compromised update channel installs agent code | Signed artifacts, pinned trust roots, rollback protection, staged rollout |
| Unsafe scan | Agent scans an unauthorized public target | Explicit scope, approval, local allow-list, deny-by-default policy |
| Data exfiltration | Raw logs or PCAP uploaded without awareness | D3 local-only default, explicit export policy, minimization and audit |
| Supply-chain compromise | Dependency or CI artifact is malicious | Lockfiles, SBOM, provenance, scanning and release signing |
| Lab escape | Vulnerable training app reaches production resources | Separate network/runtime, no production credentials, resource limits |

## Required abuse cases

1. A tenant user changes an `organization_id` in a URL, request body or job identifier.
2. A revoked agent reconnects with an old certificate.
3. An attacker replays a valid but expired job.
4. A compromised control-plane account attempts arbitrary shell execution through an agent.
5. A malicious tenant submits an archive/PCAP designed for resource exhaustion or parser exploitation.
6. A user exports D3 data despite policy forbidding export.
7. A queue message is duplicated, delayed or reordered.
8. An agent is offline longer than a job's TTL and reconnects.
9. An organization administrator attempts to change audit history.
10. A production deployment accidentally exposes VulnLab or CTFSet services.

## Security invariants

- No job executes unless signature, expiry, organization binding, agent binding, operation schema and local policy all validate.
- No tenant-owned object is returned without tenant membership and action authorization.
- No agent accepts arbitrary shell commands or uploaded executables from the control plane.
- No D3 data leaves the customer boundary without explicit policy and an auditable action.
- No scan runs outside the configured scope and authorization record.
- No training lab is reachable from production control-plane networks.
- Failure to validate identity, signature, policy or target scope results in deny.

## Residual risks

A compromised customer host can tamper with a locally installed agent or its observations. A compromised platform signing key can authorize malicious commands within the agent's supported operation set. A privileged platform operator may access sensitive metadata. These risks require customer-side hardening, HSM/KMS-backed signing keys, key rotation/revocation, least privilege, dual control and independent monitoring.

This document is an initial design baseline, not a completed penetration test or formal security certification.
