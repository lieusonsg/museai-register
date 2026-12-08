# Server states, guards, and error codes

## State names are a moving target

Observed 2026-12-05: mid-day, the post-OTP registration state renamed from
`completion_required` to `ntp_upsell` — same payload shape, same completion
funnel. A guard written against the literal name failed every fresh
mailbox and briefly led us to a false "mailbox memory" theory (see
`docs/registration-blocked-investigation.md` for the correction).

Guard rules:

- match on **sets of observed aliases**, each documented with the date it
  was seen (`{"completion_required", "ntp_upsell"}`);
- fail with the *observed* state in the error message, never a generic
  "unexpected state";
- treat a brand-new state name as a **rename candidate first** — check
  whether the payload still carries the completion fields
  (`requires_name`/`tos`) before theorizing about server-side memory.

## send-otp classification (the mailbox gate)

`POST /api/auth/native/send-otp` tells you what the server thinks of the
contact point *before* any account activity:

```
flow: "register", has_muse_account: false, registration_state: "otp_sent"
```

A released-then-recycled mailbox answers exactly this — which is how the
recycle link is proven cheap. `flow: "login"` / `has_muse_account: true`
means the contact point is still bound; stop there.

## Error-code translation table

| Code | Where | Meaning | Fix |
|---|---|---|---|
| `invalidTwoFactorState` (400) | login two-factor | waterfall id was regenerated mid-flow | one waterfall for the whole flow |
| `csrfFailed` (403) | any stateful call | session split across processes; csrf belongs to the dead half | single process/session per flow |
| `1357005` / `1357004` | auth.meta.com reset endpoints | empty/missing `fb_dtsg` + missing header trio | the page embeds a live dtsg only with the stored `fs` cookie; send `x-fb-lsd`, `x-asbd-id`, `x-fb-entry-nonce` |
| `registrationBlocked` (403) | register-completion | disposable/temp-mail registration domain | use the domain only as a spare contact point |
| `otp_timeout` (client) | code entry | no code submitted in the window | operator or mailbox API; never auto-resend blindly |
| `transport_error` (client) | pre-send-otp | proxy/token dead | safe auto-retry on a fresh token |
| `creation_uncertain` (client) | completion timeout | account may or may not exist | preserve uncertainty; never resubmit |

## Token mechanics cheat-sheet

- `jazoest = 20000 + sum(ord(c))` over the **fb_dtsg** — or over **lsd**
  when the page serves no dtsg (both verified live, both domains).
- `fb_dtsg` is embedded in `forgot_password` HTML only for a session
  holding the `fs` cookie; otherwise empty and every reset call dies with
  1357005-class errors.
- `update-password` returns a **fresh `dtsgToken`** — switch to it before
  the follow-up `two_fac_login` call or the nonce chain breaks.
- GraphQL surfaces differ by `__crn` (`…security.two_factor` vs
  `…contact_points_v2`) and by the minimal param set per surface; the
  reference builders in `app/hardening.py` are the source of truth.
- Page-render drift: some renders omit `profile_identifier`; token
  extraction must degrade gracefully (only the TOTP flow needs it).

## Uncertainty preservation (unchanged from the base tool)

Account creation is submitted **exactly once** per task. Any timeout,
crash, or restart after the completion request leaves the task
`creation_uncertain` — the operator decides, the tool never replays. This
predates the hardening work and remains absolute.
