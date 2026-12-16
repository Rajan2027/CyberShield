# VulnLab - Solutions

Full walkthroughs with exact payloads. Spoilers, obviously - try the challenges first.

## 1. SQL Injection - Login Bypass (`/challenges/sqli/login`)

The login query is built with an f-string:
```python
f"SELECT id, username, role FROM user WHERE username = '{username}' AND password_hash = '{password}'"
```
Username: `admin' --`, password: anything. The `--` comments out the rest of the query
(the password check), so SQLite just checks `username = 'admin'` and returns that row.

**Why it works:** your input becomes part of the SQL syntax, not just a value.
**Real fix:** parameterized queries (`:u`, `:p` placeholders bound separately).

## 2. Reflected XSS - Search Box (`/challenges/xss/search`)

```
http://127.0.0.1:5000/challenges/xss/search?q=<script>alert(document.cookie)</script>
```
The template renders `{{ q | safe }}`, disabling Jinja2's default escaping, so the script
tag runs as real markup instead of being shown as text.

**Real fix:** remove `| safe`; let Jinja2 escape it (the default).

## 3. Stored XSS - Comments (`/challenges/xss/comments`)

Post a comment with body: `<img src=x onerror=alert(1)>`. Reload the page - it fires for
every visitor, not just you, because it's saved to the database and rendered unescaped
every time the page loads.

**Real fix:** remove `| safe` on comment bodies; if HTML must be allowed, sanitize with an
allow-list library (e.g. `bleach`) before storing or rendering.

## 4. IDOR - View Anyone's Orders (`/challenges/idor/orders/<id>`)

You're "logged in" as user 1 (alice). Order 1 and 2 are hers. Order 3 belongs to bob:
```
http://127.0.0.1:5000/challenges/idor/orders/3
```
The server fetches whatever order id you ask for with no ownership check.

**Real fix:** `Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()`.

## 5. Auth Bypass - Predictable Remember-Me (`/challenges/authbypass/login`)

Log in as `alice` / `alice123` with "remember me" checked, then look at your cookies -
you'll see `vulnlab_remember_user=alice` and `vulnlab_remember_token=<32 hex chars>`.
That token is just `md5(username)` - no server secret, no randomness. Compute it yourself:

```bash
python3 -c "import hashlib; print(hashlib.md5(b'admin').hexdigest())"
```
Set `vulnlab_remember_user=admin` and `vulnlab_remember_token=<that hash>` as cookies
(browser dev tools → Application/Storage → Cookies, or `curl --cookie`), then visit
`/challenges/authbypass/account`. You're recognized as admin without ever knowing the
admin password.

**Real fix:** remember-me tokens must be random, server-generated, stored server-side (or
signed with a server-only secret), and tied to an expiry.

## 6. Mass Assignment - Become Admin (`/challenges/privesc/register`)

The registration form only shows username/password fields, but the server applies
*every* submitted field to the new user record. Add a `role=admin` field to the POST body
- easiest with curl, or by adding a hidden input via browser dev tools and setting its
value:

```bash
curl -X POST http://127.0.0.1:5000/challenges/privesc/register \
  -d "username=mallory&password=pw123&role=admin"
```

**Real fix:** only ever construct the new object from an explicit allow-list of fields the
client is permitted to set; never loop over "whatever was submitted."

## 7. Path Traversal - Report Download (`/challenges/traversal/report`)

```
http://127.0.0.1:5000/challenges/traversal/report?name=../secret_internal.txt
```
The `name` parameter is joined onto the reports folder and read with no check that the
result stays inside it, so `../` walks up a directory and reads a file that was never
meant to be downloadable.

**Real fix:** resolve the final path and verify it's still inside the intended base
directory before reading it (or only allow names from a fixed list).

## 8. Command Injection - Ping Tool (`/challenges/cmdi/ping`)

Host field: `127.0.0.1; cat /etc/hostname` or `127.0.0.1 && id`. Your input is spliced
into a shell command string (`ping -c 1 -W 1 <your input>`) run with `shell=True`, so
shell metacharacters (`;`, `&&`, `|`, backticks) let you chain on arbitrary commands.

**Real fix:** never build a shell string from user input; use
`subprocess.run(["ping", "-c", "1", "-W", "1", host], shell=False)` with the argument as
its own list element, and validate `host` looks like a hostname/IP first.

## 9. SSRF - URL Preview (`/challenges/ssrf/preview`)

There's a simulated "internal" endpoint at `/challenges/ssrf/internal/secret` that's only
meant to be called server-to-server. Point the preview feature at its full URL:
```
http://127.0.0.1:5000/challenges/ssrf/internal/secret
```
The server fetches whatever URL you give it and shows you the response, so you've made
the *server* reach an endpoint on your behalf - in a real deployment this is how
attackers reach cloud metadata services (`169.254.169.254`) or internal-only admin panels
they could never reach directly.

**Real fix:** resolve the hostname and check the IP isn't private/link-local/loopback
*before* connecting (and again after any redirect); use an allow-list of permitted
hosts/schemes rather than trying to block a deny-list.

## 10. Weak JWT - Forge Admin Token (`/challenges/jwt/login`)

1. Log in with `guest` / `guest`. You get a cookie `vulnlab_jwt` - a JWT
   (`header.payload.signature`, each part base64url).
2. Decode the header and payload (paste into [jwt.io](https://jwt.io), or by hand:
   `python3 -c "import base64,json; print(json.loads(base64.urlsafe_b64decode('<part>'+'==')))"`).
   You'll see `{"alg": "HS256", ...}` and `{"user": "guest", "role": "user"}`.
3. Build a new token: header `{"alg": "none", "typ": "JWT"}`, payload
   `{"user": "guest", "role": "admin"}`, base64url-encode each (no padding), join with
   dots, and leave the signature empty:
   ```bash
   python3 -c "
   import base64, json
   def b64(d): return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b'=').decode()
   h = b64({'alg':'none','typ':'JWT'})
   p = b64({'user':'guest','role':'admin'})
   print(f'{h}.{p}.')
   "
   ```
4. Set that as the `vulnlab_jwt` cookie and visit `/challenges/jwt/admin`.

The server's verification code reads `alg` out of the *token itself* and skips signature
checking entirely when it says `"none"` - so a forged, unsigned token is accepted as long
as it claims to need no signature.

**Real fix:** never let the token decide how it should be verified; the server must pin
one accepted algorithm itself (e.g. PyJWT's `jwt.decode(token, key, algorithms=["HS256"])`,
which refuses anything else by design).
