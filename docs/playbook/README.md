# Playbook — building a new tool from this project

Audience: the agent (or human) cloning this repo's capability into a new
tool. The protocol references (`docs/two-factor.md`, `docs/contact-point.md`,
`docs/login.md`, plus `docs/development.md` checkpoints) describe *what the
wire looks like*. This playbook describes **what bites** — every entry below
is a trap we actually fell into, paid for, and can reproduce.

## The set

| File | What it prevents |
|---|---|
| `session-and-ip-continuity.md` | The #1 killer: deferred passes exiting from the wrong IP, dead sessions, wrong step order, half-followed bootstraps |
| `otp-mail-delivery.md | Believing `201` means "mail sent"; sender-filter bugs; mailbox rate-limits; how to isolate delivery faults |
| `proxy-providers.md` | Sticky-session semantics, re-render hazards, provider pool health, when a retry is safe |
| `server-states-and-guards.md` | State renames mid-day, error-code meanings, tolerant guards, uncertainty preservation |
| `agent-pitfalls.md` | Reasoning failures: premature conclusions, self-deceiving verifications, multi-variable changes |

## The ten commandments (short form)

1. **One account = one HTTP session = one exit IP = one fingerprint.** Every
   later pass on that account replays the same rendered proxy endpoint and
   the same identity, or Accounts Center SSO bounces it to `/login/`.
2. **`send-otp` → 201 means the server accepted the request, not that mail
   was delivered.** Delivery is a separate claim needing a separate probe.
3. **Password creation is always the LAST hardening step.** It invalidates
   the authenticated session everything else needs.
4. **Never remove the last confirmed contact point.** Gate removal on a
   spare confirmed in the same run.
5. **Follow redirect chains hop-by-hop** where cookies matter;
   `allow_redirects=True` can stop at a 200 that mints nothing.
6. **One waterfall id per flow**, one process per session split — otherwise
   `invalidTwoFactorState` / `csrfFailed`.
7. **Guards accept state-name aliases** and record the observation date;
   Meta renames states without notice (`completion_required` → `ntp_upsell`
   happened mid-day).
8. **Account creation is submitted exactly once.** Timeout → mark
   uncertain, never auto-replay.
9. **Assert wire observables, not intentions** — print the exit IP per
   attempt, compare fingerprint hashes, never trust "I used the same ssid".
10. **Two hypotheses minimum before concluding.** Find the probe that
    discriminates them; keep a control (a brand-new mailbox, a known-good
    account) before blaming memory or reputation.

## Acceptance checklist for a new tool

Before trusting a clone against a live account, it must pass all of:

- [ ] Offline: RFC 6238 vectors, `jazoest`, envelope encrypt/decrypt
      round-trip (see `tests/test_hardening.py`).
- [ ] Fixture: full registration → hardening order assertions, removal gate
      (see `tests/test_hardening_order.py`).
- [ ] Live, disposable account, no browser involved:
  - [ ] registration completes; invite redeemed; own code minted;
  - [ ] TOTP enabled in-task **or** by a deferred pass that prints the same
        exit IP as the registration;
  - [ ] spare contact point confirmed with the OTP read from its mailbox
        API;
  - [ ] registration email released; account still reachable via spare;
  - [ ] password created through the forgot-password chain;
  - [ ] a **recycle** run: the released mailbox re-registers a second
        account end-to-end.
- [ ] Every deferred pass logs its exit IP next to the stored endpoint.
- [ ] No secret (mailbox, credential, seed, token) appears in any doc,
      event log, or commit.

If any box stays unchecked, the tool is not done — it is politely failing
somewhere you have not looked yet.
