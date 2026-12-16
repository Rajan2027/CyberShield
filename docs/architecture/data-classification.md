# Data Classification and Residency Policy

| Class | Examples | Default handling | Central storage |
|---|---|---|---|
| D0 Public | Public docs, product version | Normal transport | Allowed |
| D1 Internal | Agent status, tool version, job state | TLS; tenant-scoped access | Allowed |
| D2 Sensitive | Findings, internal hostnames/IPs, usernames, event metadata | TLS, encryption at rest, RBAC, audit and retention | Allowed only under organization policy |
| D3 Restricted | Raw PCAP, email body, logs, source archives, credentials, private keys | Customer-local processing; minimize and redact | Denied by default; explicit export policy required |

## Mandatory rules

- Secrets and private keys are never sent to the control plane as job parameters or results.
- Password-analysis operations must not persist or transmit submitted plaintext passwords.
- Raw evidence is retained locally only as long as the customer configures; temporary files are removed in `finally` blocks.
- Central findings must redact credential-like values and avoid including raw payloads by default.
- Every export records actor, organization, data class, purpose, time, destination and policy decision.
- Retention and deletion must cover primary storage, object versions, queue payloads, replicas and backups according to the organization's policy.
