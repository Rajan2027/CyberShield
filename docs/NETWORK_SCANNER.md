# Network Scanner

Phase 1 of the Network Scanner: authorized host discovery and TCP port scanning, with saved history.
It runs on the CyberShield server and keeps every result under the organization that started the scan.

## What is built, and what is not

| Built (phase 1) | Not built yet |
| --- | --- |
| Scope policy enforced on the server (IPv4, IPv6, CIDR, host names) | TLS and certificate analysis |
| Host discovery by TCP connection, reverse DNS, MAC from the local ARP cache (Linux) | Findings, severity and a risk score |
| TCP port scan with five honest states, rate limit, cancel, time limit | Asset inventory across scans |
| Banner capture, and service naming with a stated confidence | Scan comparison |
| Background scans, live progress, history, retention, audit log | Schedules, alerts and email |
| Roles, organization isolation, quotas | PDF, CSV and JSON reports |
| The Network Scanner page, 8 API endpoints, migration, 142 tests | Operating system detection, UDP, agent-run scans |

Version identification is not done. A banner is shown as observed text and is never reported as a verified version.

## Security model

1. **Authorization is recorded.** Starting a scan needs a confirmation, the name of the person who authorized it and an optional reference. They are stored with the scan, together with the exact wording that was confirmed.
2. **The server decides the scope.** Nothing in the browser is trusted. Every address a target expands to is checked, and one bad address refuses the whole target.
3. **Never scannable**, whatever the configuration: link-local addresses, cloud metadata addresses (169.254.169.254, 169.254.170.2, 100.100.100.200, fd00:ec2::254), multicast, broadcast, reserved and unspecified addresses. An IPv4 address written as IPv6 (`::ffff:a.b.c.d`) is checked as the IPv4 address.
4. **Loopback** is refused unless an administrator sets `CYBERSHIELD_SCAN_ALLOW_LOOPBACK=1`.
5. **Who may be scanned**
   - Development with no approved ranges: private networks only (RFC 1918 and unique local addresses).
   - Any environment with approved ranges: only those ranges. A public address works only if it is listed.
   - Production with no approved ranges: nothing. This fails closed.
   - Blocked ranges always win over approved ones. A bad entry in either list stops scanning until it is fixed.
6. **Host names** are resolved once. Every address must be allowed, and the scan connects to those addresses only, so a later DNS change cannot move it. Names that look like numbers (`2130706433`, `0x7f.1`) are refused before any lookup.
7. **Nothing is passed to a shell.** The scanner opens sockets itself. It sends no data, tries no credentials and reads at most 256 bytes a service announces on its own. Banners are reduced to printable ASCII.
8. **Limits**: 32 targets, 1,024 addresses (IPv4 /22, IPv6 /120), 4,096 ports and 250,000 connection attempts per scan; timeout 0.2 to 5 s; 1 to 1,000 connections per second; 1 to 128 in parallel; 256 sockets open across all scans; 2 scans per organization at once and 20 per hour; 60 minutes per scan by default.
9. **Roles.** Owners, admins and analysts start and cancel scans. Owners and admins delete scans and read the audit trail. Viewers read results.
10. **Isolation between organizations.** Every query filters by organization. An id from another organization answers 404, the same as an id that does not exist.
11. **Audit.** Created, started, finished, cancelled, deleted and *denied* attempts are recorded in `cs_ns_audit`, which outlives the scan.

### What the application cannot do for you

The scope checks run inside the application. Your prompt and good practice also require **network-level isolation**, and only your deployment can provide it:

- Run CyberShield where its outbound traffic is limited by a firewall or security group. Allow it to reach only the networks you approve, and deny it your management, database and metadata networks.
- Put those same networks in `CYBERSHIELD_SCAN_DENIED_RANGES` so the application refuses them too.
- Do not expose the scan API to the public internet without sign-in. In production it requires a token and refuses everything else.

## Configuration

| Variable | Meaning | Default |
| --- | --- | --- |
| `CYBERSHIELD_SCAN_ALLOWED_RANGES` | Comma-separated networks that may be scanned | none |
| `CYBERSHIELD_SCAN_DENIED_RANGES` | Networks that are always refused | none |
| `CYBERSHIELD_SCAN_ALLOW_LOOPBACK` | `1` allows 127.0.0.0/8 and ::1 | off |
| `CYBERSHIELD_SCAN_MAX_SECONDS` | Longest scan, 30 to 86,400 | 3,600 |
| `CYBERSHIELD_SCAN_RETENTION_DAYS` | Days results are kept, 1 to 3,650 | 90 |

The values are read for every scan, so a change applies to the next scan. A scan that is waiting is checked again when it starts. The Settings page shows the current scope and limits.

## How a scan works

1. **Create.** The API validates the targets, ports and limits, records the authorization, saves the scan as `queued` and hands it to a background worker (two at a time).
2. **Discover** (more than one address, unless skipped). Each address gets up to nine TCP connection attempts on common ports. An answer of any kind, a completed connection or a refusal, proves a host is there. Silent addresses are not saved.
3. **Scan ports.** Each port on each responding host gets one connection attempt. Single targets are always scanned and saved.
4. **Finish.** Host names come from reverse DNS (2 s limit each). MAC addresses come from the Linux ARP cache and exist only for hosts on the same network segment. Results are saved in one step.

Status moves only forward: `queued`, `running`, then `completed`, `failed` or `cancelled`. A cancel keeps the partial results. A scan that hits its time limit is `failed` and keeps its partial results.

### Port states

| State | Meaning |
| --- | --- |
| open | The TCP connection completed |
| closed | The host refused the connection, so it is there and nothing listens |
| filtered | No answer before the timeout. A firewall may drop the packets, or the host may be down |
| unreachable | The network reported the host or network as unreachable |
| unknown | The connection failed for another reason. The error code is saved |

A timeout is never reported as open or closed.

### Limits of the method

- **Windows waits at least 2.2 seconds per connection.** Windows retries a refused connection for about two seconds before it reports the refusal, so a shorter wait would show closed ports as filtered. Scans that run on Windows are slower for that reason. The scan page shows the wait that was used.
- A host that silently drops every discovery port looks down. Use "skip discovery" to scan it anyway.
- Closed and filtered ports are counted per host, not saved one by one, unless the scan asks for them (at most 50,000 saved ports per scan).
- Progress is real counts. During discovery it counts addresses. During the port scan it counts connection attempts. No overall percentage is invented across the two.
- Results are written when the scan ends. A server restart during a scan marks it failed ("interrupted"). Workers run inside the API process, so run one API process per database for now.
- IPv6 networks are scanned the same way, but discovery there is limited to hosts that answer the same probes.

## API

All paths start with `/api/network`. In production send `Authorization: Bearer <token>` and `X-Organization-ID`. In development with no token, scans belong to one local organization.

| Method and path | Purpose | Roles |
| --- | --- | --- |
| `GET /policy` | Effective scope, limits, authorization wording, your role | any member |
| `POST /targets/validate` | Check targets and ports without scanning | any member |
| `POST /scans` | Create a scan (201). 400 for scope or authorization, 429 for quotas | owner, admin, analyst |
| `GET /scans` | List scans, newest first (`status`, `limit`, `offset`) | any member |
| `GET /scans/{id}` | Status, phase, progress and authorization | any member |
| `POST /scans/{id}/cancel` | Cancel a queued or running scan (409 if finished) | owner, admin, analyst |
| `DELETE /scans/{id}` | Delete a finished scan and its results (204) | owner, admin |
| `GET /scans/{id}/hosts` | Responding hosts with per-state port counts | any member |
| `GET /scans/{id}/ports` | Saved ports. Filters: `state`, `ip`, `port`, `service`. Paged | any member |
| `GET /scans/{id}/audit` | The scan's audit trail | owner, admin |

Create body:

```json
{"name": "Office network", "targets": ["192.168.1.0/24", "files.internal.example"], "ports": "top",
 "timeout": 1.0, "rate": 200, "concurrency": 64, "discovery": "auto", "store_closed": false,
 "authorization": {"confirmed": true, "authorized_by": "A. Person", "reference": "CHG-1042"}}
```

## Database

Created by migration `20261219_10`. Every table has `organization_id`.

| Table | Holds |
| --- | --- |
| `cs_ns_scans` | One row per scan: status, phase, configuration, authorization record, counters, times, expiry |
| `cs_ns_targets` | The targets as typed, their kind and the addresses they expanded to (the pinned addresses) |
| `cs_ns_hosts` | Responding hosts: address, name, MAC, evidence, per-state counts. Unique per scan and address |
| `cs_ns_ports` | Saved port results: state, service, confidence, method, banner, error code, round-trip time |
| `cs_ns_audit` | Audit trail with no foreign key to the scan |

Deleting a scan, or letting retention remove it, deletes its targets, hosts and ports. Retention runs when the server starts.

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| "No scan ranges are approved yet" | Production needs `CYBERSHIELD_SCAN_ALLOWED_RANGES` |
| "is outside the ranges an administrator has approved" | The address is not inside any approved range |
| "The scan policy is misconfigured" | One range in the approved or blocked list is not a valid network |
| "is a loopback address" | Set `CYBERSHIELD_SCAN_ALLOW_LOOPBACK=1` for a controlled test |
| Scan stays `queued` | Two scans are already running. It starts when one ends |
| 429 on create | Two active scans, or 20 started in the last hour, for this organization |
| Scan `failed`: restart | The server stopped while it ran. Start it again |
| Scan `failed`: time limit | Use fewer ports or hosts, a shorter timeout or a higher rate |
| Every host shows filtered | A firewall drops the probes, or the scanner is on a restricted network |
| No MAC addresses | MACs come from the Linux ARP cache and only for hosts on the same segment |

## Next phases

2. Service and TLS analysis, findings, risk scoring, asset inventory.
3. Scan comparison and reports (PDF, CSV, JSON).
4. Schedules, change detection, alerts and email.
5. Optional scans through customer agents for networks the server cannot reach.
