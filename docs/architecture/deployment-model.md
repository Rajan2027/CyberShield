# Hybrid Deployment Model

## Control plane

Recommended production components:

- Reverse proxy/WAF terminating public HTTPS.
- FastAPI API replicas behind the proxy.
- OIDC identity provider.
- PostgreSQL for organizations, users, agents, jobs, findings and audit metadata.
- Durable queue for job dispatch and worker coordination.
- Separate worker processes for CPU- or I/O-intensive analysis.
- Object storage only for explicitly approved artifacts.
- KMS/secrets manager for signing and encryption keys.
- Central logs, metrics, traces and alerting.

## Customer environment

- One or more agents per customer environment, deployed as a hardened service/container.
- Outbound-only HTTPS to the control plane by default.
- Local tool execution with explicit target scope and local resource caps.
- Optional local database/spool for disconnected operation.
- Local administrator controls for pause, revoke, update and uninstall.

## Network policy

- Public ingress exposes only the reverse proxy and required identity callbacks.
- Database, queue, object storage, worker administration and metrics endpoints are private.
- Agent egress is restricted to configured control-plane endpoints and approved update/artifact sources.
- No public inbound agent port is required.
- VulnLab and CTFSet run in a separate isolated training network with no route to production data or credentials.

## Environments

Separate development, test, staging and production environments, identities, databases, queues, signing keys and secrets. Production secrets must not be copied into development. A single-host Compose deployment is suitable only for development/demo and must be labelled as such.
