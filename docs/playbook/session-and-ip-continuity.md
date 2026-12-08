# Session and IP continuity — the #1 killer

Case study (2026-12-06, a clone tool): registration succeeded, in-task
hardening hit the SSO window, and **every deferred pass failed for 45
minutes** with `302 → /login/?next_uri=…` even though the operator believed
they were retrying "with the registration's own sticky ssid". Root cause:
the tool's proxy engine re-rendered the template on every process start,
rolling a **fresh ssid = fresh exit IP**, and Accounts Center refused the
session from the wrong IP. The clone then concluded — wrongly — that the
SSO needed a browser visit to be "provisioned". The reference tool ran the
identical recipes with no browser at all, twice, the evening before.

## The invariant

**One account = one HTTP session = one exit IP = one fingerprint.**

- The Accounts Center SSO hop (`GET accountscenter.meta.com/...`) returns
  200 **only from the exit IP that registered the account** (and, after a
  re-login, from the IP that performed it). From any other IP it answers
  `302 → /login/?next_uri=…`; the login shell renders with
  `NON_FACEBOOK_USER_ID:"0"` and `IS_FRL_USER:1` — device recognized, no
  user session. That exact signature means *wrong IP*, not "not
  provisioned".
- The fingerprint (TLS profile + UA + Client-Hints + accept-language) must
  be the same one that minted the cookies. Restore it from the stored
  `protocol_fingerprint`, do not regenerate.

## Contract for any deferred pass

1. At registration time, persist **the rendered proxy endpoint** (the
   concrete URL with its sticky token) next to the cookies, in the
   encrypted credential store.
2. Every later pass replays that endpoint **verbatim**. If your proxy
   engine has a `render(template)` step, it must have a mode that does not
   rotate sticky markers (`rotate_markers=False`); the default re-roll
   behavior silently breaks literal `ssid-…` strings too — that is the bug.
3. The pass prints its exit IP next to the stored endpoint, every attempt.
   If they diverge, stop and fix the engine; do not interpret the bounce.
4. Idempotency: every step must tolerate "already done" (an enabled TOTP →
   reuse the stored seed; a confirmed spare → skip to the next step).

## What invalidates what

| Action | Session afterward |
|---|---|
| Contact point add / verify / remove | still valid |
| TOTP enable | still valid |
| VM wake / redeem / invite mint | still valid |
| **Password creation (`update-password`)** | **prior auth session dead** — SSO now needs a full re-login |
| Splitting a flow across two sessions/processes | `csrfFailed` (the csrf token belongs to the dead half) |

## Canonical hardening order (derived from the table)

```
redeem invite  →  enable TOTP  →  add + confirm spare  →
release registration email  →  create password (LAST)
```

- Redeem runs **before** hardening because password creation kills the
  session redeem needs.
- The registration email is released only after a spare was confirmed *in
  the same run* — an account must never end up contact-less. After release
  the default contact point flips to the newest confirmed email, so the
  password-reset nonce arrives at a mailbox your tool can read
  automatically.
- With this order no step after the password is needed; nothing ever has
  to re-log in.

## Bootstrap hop chain — follow it yourself

The Meta → Muse session bootstrap must be followed **hop-by-hop**
(`allow_redirects=False`, loop over `Location`):

```
POST <bootstrap> (frl_access_token)
  302 → …/oidc/callback…
  302 → muse.ai…
  307 → muse.ai/access/disclosure…
  200  disclosure page
```

`allow_redirects=True` can return a **200 at the bootstrap URL** having
minted **no** `auth.meta.com` cookies — the session looks alive on
`muse.ai` while every Accounts Center call bounces. Symptom in the wild:
"bootstrap chain succeeds (302 → oidc/callback → 200)". A 200 at an
intermediate hop is a failed chain, not a completed one.

Login flows have two more traps (full recipe in `docs/login.md`): one
`X-Hatch-Waterfall-Id` for the *whole* flow (else `400
invalidTwoFactorState`), and one process per session (else `403
csrfFailed`).

## The propagation window (a real but short thing)

A freshly created account's Accounts Center SSO answers 404/login-redirect
for **minutes** even from the correct IP. This is the one legitimate
reason a first hardening pass fails:

- page fetch: 5 attempts × 5 s per page (`hardening._html`);
- outer pass: a few attempts tens of seconds apart;
- if still bouncing, run a deferred pass minutes later — with the same
  endpoint and fingerprint it succeeds on the first try (observed twice).

Do not confuse the two failure modes: same-IP bounce that persists for
tens of minutes is **not** propagation — check the exit IP first.
