# Invitations and password reset

## How it works
- **Invite:** an owner or admin enters an email and a role (only owners can invite admins). The person opens the link, enters a name and a password, and the account is created. Links work once and expire after 72 hours. A new invitation to the same address replaces the old one. Pending invitations can be revoked.
- **Forgot password:** "Forgot your password?" on the sign-in screen asks for an email. The answer is the same whether or not the account exists. If the server can send email, a one-hour link goes to that address.
- **Owner reset link:** if email is not set up, an owner presses "Reset link" next to a member and passes the one-time link on through a channel they trust. The older "Set password" action still exists.
- Using a reset link signs the person out everywhere. It does **not** turn off two-factor sign-in; an owner must use "Reset two-factor" for that.

## Email is optional
Set `CYBERSHIELD_SMTP_HOST` and `CYBERSHIELD_PUBLIC_URL` (see `.env.example`). Links are built from `CYBERSHIELD_PUBLIC_URL`, never from the request, so a forged Host header cannot point a link elsewhere. When email is sent, the link is not shown on screen.

## Security properties
- 256-bit random tokens; only the SHA-256 is stored; a token works once; an invite token cannot be used as a reset token.
- The token sits after `#` in the link, so the browser does not send it to the server when opening the page, and the page removes it from the address bar and history.
- Failed token attempts are throttled per address (5 per 15 minutes by default); forgot-password requests are throttled per address and per email.
- Events are written to the audit chain (`invitation_created`, `invitation_accepted`, `invitation_revoked`, `password_reset_requested`, `password_reset_completed`, `reset_link_issued`). Tokens are never logged.

## Limits
- Email delivery has only been tested against a mocked sender, not a real SMTP server.
- Forgot-password email is sent after the response, so mail-server latency no longer shows. A real account still does a small extra database write, so a very precise timing measurement could still tell them apart.
- An invitation to an address that already has an account is refused; adding an existing user to a second organization is not supported yet.
- Whoever can read the invited person's mailbox can accept the invitation. That is inherent to email links.
