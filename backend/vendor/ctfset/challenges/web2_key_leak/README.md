# Web 2 - Key Leak (Medium)

Same running app as challenge 1 (http://127.0.0.1:5050/). There's an admin-only
endpoint at `/api/admin/flag` that needs an `X-Api-Key` header - and somewhere else
in the app's API, that key has already leaked.

**Flag format:** `CTFSET{...}`
