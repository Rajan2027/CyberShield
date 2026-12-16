# ADR-001: Hybrid Control Plane and Customer-Side Agent

- **Status:** Accepted as target architecture
- **Date:** 2026-11-24

## Context

CyberShield contains local analysis tools that may process source code, logs, email, packet captures and network targets. Centralizing all raw customer data in a SaaS backend creates avoidable privacy, residency and trust problems.

## Decision

Separate management from execution. A central control plane manages organizations, users, agents, policies, jobs and normalized findings. A separately deployed customer-side agent executes approved tool adapters locally and communicates outbound over authenticated TLS. Each job is independently signed and checked against local policy.

## Consequences

Positive:
- Raw evidence can remain in customer infrastructure.
- Customer networks do not need inbound agent ports.
- Local policy can constrain even a compromised control plane.
- The platform can support on-premises and private-cloud deployments.

Costs:
- Agent lifecycle, key rotation, offline behavior and version compatibility become product responsibilities.
- Distributed jobs require idempotency, expiry, retries and observability.
- Deployment and support complexity increases.

## Rejected alternatives

- **Central SaaS-only execution:** rejected as the default because raw customer evidence would need to cross the trust boundary.
- **Agent-only desktop tool:** rejected as the long-term product because it lacks centralized organization, policy and fleet management.
