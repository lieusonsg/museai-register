# Proxy providers — sticky sessions, rotation, and pool health

Two residential providers were used against the live service (credentials
stay out of docs and commits; shapes only):

| Property | Provider A (socks5) | Provider B (http) |
|---|---|---|
| Sticky marker | `Lsid-<token>-TTL-<minutes>` | `ssid-<token>-sst-<minutes>` |
| Rotate by | replacing the token | replacing the 10 chars after `ssid-` |
| New token = | new exit IP (sample twice to confirm) | new exit IP |
| Observed failure | pool stopped accepting **new** sessions late in a heavy day: 4/5 fresh tokens died at SOCKS handshake (`curl: (97)`) | individual tokens flake early (~1/4): connection dies seconds after the first successful request |

## Semantics that matter

- **Stickiness is keyed by the token string.** Render the same token →
  same exit for the TTL window. Render a *new* token → new exit, always.
  Therefore: **render once per account, persist the rendered endpoint,
  replay it verbatim forever after** (see
  `session-and-ip-continuity.md`).
- **`render()` must not be its own hazard.** If your proxy engine
  re-rolls sticky markers by default — including literal tokens pasted
  into a "fixed" string — then every process restart silently changes the
  exit IP. This exact default caused a clone tool's 45-minute "SSO never
  works" incident. Provide `rotate_markers=False` and use it for replay.
- Verify stickiness the dumb way: two `api.ipify.org` samples through the
  same rendered endpoint must match; a re-render must differ.

## Pool health and provider switching

- A provider can degrade selectively: existing sticky sessions keep
  working while **new** session creation fails. Symptom is a clean
  transport error at the very first hop. That is the moment to switch
  providers (both shapes are supported by the same URL builder — scheme is
  the only difference).
- Switching providers mid-investigation changes **two** variables (exit
  range *and* whatever you were testing). When we switched, we kept the
  old provider running in a probe to keep the comparison honest.

## When a retry is safe (and when it never is)

| Failure point | State on the server | Retry |
|---|---|---|
| Transport error before `send-otp` (bootstrap death, dead token) | nothing submitted | safe, with a **fresh token** |
| `send-otp` delivered, code never arrives | OTP mail maybe queued | new mailbox or wait; do **not** re-submit blindly (rate-limits the mailbox) |
| `confirm-otp` rejected (bad code) | flow still open in same session | submit the newer code in the same session |
| Account-creation request timed out | **unknown** | never auto-retry; mark `creation_uncertain` and stop |
| Hardening step failed | account intact, steps are idempotent | deferred pass later, same endpoint + fingerprint |

The pre-send-otp transport death is deliberately cheap: the reference
task runner died at bootstrap on a flaky token and was rerun on a fresh
one with no side effects. Build your runner so that this is the *only*
failure class that auto-retries.
