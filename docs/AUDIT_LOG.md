# Audit log

CyberShield keeps a hash-chained audit log in the table `cs_audit_chain`.

## What is recorded
Sign-ins (success, failure, throttled), sign-outs, member and role changes, organization and agent actions that already wrote audit events, every successful `POST /api/...` tool run (`tool.run`, with the path only, never the request body), and report exports (`report.export.html|md|csv`, `report.print`).

Request bodies, passwords, tokens and scan results are never written to the log.

## How tamper evidence works
Each event stores `hash = SHA-256(previous_hash + canonical event fields)`. `GET /api/organizations/{org}/audit/verify` recomputes the chain from the first event. Editing a row, deleting one in the middle, or inserting or reordering rows breaks the chain and the response names the first bad event number.

## What it does not protect against
- Someone with write access to the database can rebuild the whole chain with valid hashes.
- Deleting the newest events leaves a shorter chain that still verifies. Save the `head` hash after a verification and pass it as `expected_head` next time; any difference is reported.
- The chain is global, one per database. On PostgreSQL, each writer takes an advisory lock until its transaction ends, so several API processes queue instead of forking the chain (tested with 3 workers and 10 parallel writer threads). SQLite has no such lock here: use one API process with SQLite.
- In development and desktop mode there is no forced login, so events from the local UI have no user attached unless the person signed in (Control plane page).

## Roles
`owner`, `admin`, `analyst`, `viewer` (enforced by the existing identity module). Only owners and admins can read or verify the audit log. In production mode (`CYBERSHIELD_ENV` not a development value) every `/api` tool call needs a bearer token and `X-Organization-ID`; viewers are read-only.

## Using it
In production mode the app opens on a sign-in screen (or a create-first-account screen on a new database, which needs the setup token `CYBERSHIELD_BOOTSTRAP_TOKEN`). The token is kept in memory, so a page reload asks for the password again; an expired session brings the screen back. Control plane page: sign in, choose the organization, then use "Load recent events" and "Verify chain". The signed-in session is shared with every other page, so tool calls carry your identity. The token lives in memory only and is gone on reload.

## Migration
Production databases need `alembic upgrade head` (revision `20261208_06`). Development databases create the table automatically.
