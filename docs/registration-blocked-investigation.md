# Registration-blocked investigation

Updated: 2026-11-16, Asia/Taipei.

## Finding

The observed failure is a native account-creation refusal, not an OTP failure.
The latest production task actually used Chrome 152 / Windows / Japanese.
Homepage returned 200, restart 201, send-otp 201, confirm-otp 200, and the single
register-completion request returned 403 / registrationBlocked. Two exit-IP
samples agreed. Agreement does not prove that every target connection used the
same IP.

The operator corrected the initial comparison and confirmed that a browser can
register the same mailbox with the same exit IP. This prioritizes differences
in protocol inputs and session context over a blanket mailbox or exit-IP ban.
It does not isolate a particular cookie, header, input value, TLS feature or
telemetry request. The exact successful browser request from this comparison
has not been captured here.

## Established differences and limits

- Account identity UUID and SHA256 are local audit identifiers. The seed selects
  and preserves a browser profile; it is not a site-issued device credential.
  They are not sent as a device token. HTTP sessions and server-issued cookies
  are freshly acquired for each new task, not restored from the identity record.
- The supplied older successful HAR already had datr, dpr and wd cookies before
  recording began. Their original initialization is not in the capture. It also
  contains the AYMH redirect chain, ps_l/ps_n and CAA/Falco requests. The wrapper
  does not call the pinned upstream CAA/Falco collectors. This is a traffic
  difference; neither the upstream comments claiming they are optional nor
  their presence in the HAR proves whether the server uses them for acceptance.
- A fresh, read-only current homepage request set datr through HTTP Set-Cookie.
  Therefore the absence of browser JavaScript does not establish that datr is
  missing. Cookie state of the already-closed failed task was not recorded.
- The current served native request builder was examined in
  `/_next/static/immutable/chunks/0ythp9hrvnt8u.js`: restart uses resume=false;
  confirmation conditionally sends supports_muse_link_transparency; the
  completion payload contains birthday, optional names, dynamic terms version
  and the remember-device answer. The inspected request builder does not add a
  standalone Canvas/WebGL fingerprint token. Other server-side signals remain
  outside this observation.
- That frontend maps registrationBlocked to a generic creation-refusal message,
  separately from invalidName, underageRegistration, tosContentVersionMismatch,
  csrfFailed and checkpointRequired. Its error parser also reads
  onboarding_failure_code. This is not a public explanation of the server rule.
- The previous application retained only HTTP status and the top-level error
  type. Historical task records cannot recover discarded response fields or
  cookie state. Increasing the browser version alone did not resolve the refusal
  in the operator's latest test.

## Observation added

Native requests now retain bounded metadata: known payload field names, boolean
options, CSRF/waterfall header presence, known unexpired Muse cookie names in the
jar before/after each request, response field names, numeric onboarding failure
code, checkpoint-URL presence, status and registration state. Transport failures
retain only the exception class. Only five fixed Muse native paths are observed.

The task page can export this through **Export sanitized diagnostics** (Chinese
UI label) / GET `/api/tasks/{id}/diagnostics`. It excludes mailbox, names,
birthday, proxy credentials, OTP, cookie values, CSRF, response detail, unknown
fields and redirect/checkpoint URL contents. Snapshots persist with task history.
Jar names are not a capture of actual Cookie headers, nor proof of valid cookies.
Old tasks have no retroactively reconstructed snapshots.

The observer preserves request arguments, response objects, exception identity
and existing single-completion behavior. No collector, cookie injection, replay,
browser registration or automated account retry was introduced by this change.

## Next evidence

Compare a fresh successful browser HAR with a failed task's diagnostic export,
keeping email, exit IP, profile inputs, timing and cookie-history differences
explicit. An already-created mailbox must not be used as a fresh registration
control. If both responses remain generic, server-side logs or a controlled
comparison are required to identify the actual decision rule. Do not label any
traffic difference as the cause without an acceptance comparison.

## New data points (2026-12-05, tempmail + recycled-mailbox probes)

Two additional refusal shapes were observed while testing the folded
post-registration hardening (both from the patched app, sanitized
diagnostics retained in the store):

1. **Temp-mail domains refused at completion.** Two fresh mailboxes on
   tradacauoai domains (`chatgptnhanquenmatkhau.click`), two different
   proxy ssids (different exit IPs), different random local parts: both
   passed send-otp (`flow: register`) and confirm-otp
   (`completion_required`), then `register-completion` returned
   `registrationBlocked`. Exit IP is therefore excluded as the single
   variable for these two samples; the shared variable is the mailbox
   domain (or provider reputation). The same domains DO receive Meta OTP
   mail and work as Accounts Center contact points — the refusal is
   specific to the registration surface.

2. **Recycled registration mailbox diverges at confirm-otp.** After the
   original gmail was removed as a contact point (account still alive,
   logged in via tempmail), send-otp still classifies it as a fresh
   registration (`flow: register`, `otp_sent`). The OTP itself is accepted
   (HTTP 200, no error), but confirm-otp answers
   `registration_state: "ntp_upsell"` with `requires_name`/`tos` fields —
   not `completion_required` — so the app correctly stops before any
   creation attempt. The server thus remembers prior mailbox usage past
   contact-point removal; the address is "free" for OTP delivery but not
   for the fresh-account funnel. Whether the ntp_upsell branch can still
   lead to account creation is untested (needs a browser capture of that
   screen).

No automated retries were performed; each attempt was a separate task with
one changed variable, per the uncertainty rules above.

Clean-run confirmation (2026-12-05, later same day): the recycled-gmail
divergence is **mailbox-bound, not environment-bound**. A second attempt
eliminated every shared variable with the original registration: fresh
proxy ssid (exit IP 122.31.185.214, never used against this mailbox or
account), fresh scratch store — which also means a fresh random protocol
identity (per-store identity key, so no shared fingerprint with the
original registration — verified in `storage.identity_for`), fresh
cookies, and a different name/DOB. Result identical: send-otp classifies
as `flow: register`, the OTP is accepted (HTTP 200), confirm-otp answers
`registration_state: ntp_upsell` (`requires_name`/`tos`) and never
`completion_required`. The earlier IP-overlap theory is rejected; Meta's
mailbox registry remembers prior use past contact-point removal.
Untested: what the `ntp_upsell` branch itself leads to (needs a browser
capture of that screen).


## Correction (2026-12-05, evening): ntp_upsell is the renamed completion state

A registration with a **brand-new gmail mailbox** (fresh IP, fresh identity,
never used anywhere) also answered `registration_state: ntp_upsell` at
confirm-otp — with the same `requires_name`/`tos` payload shape. Accepting
that state and submitting register-completion succeeded end-to-end (account
created, verified, hardened). Therefore:

- `ntp_upsell` is the server's NEW normal post-OTP registration state (the
  flow was renamed server-side during this day; the earlier
  `completion_required` responses came from before the change). It is not a
  mailbox-memory signal.
- The recycled-gmail conclusion above is **retracted**: those runs stopped
  only because the app's guard rejected the unrecognized state name.
  Whether the recycled mailbox can complete registration is REOPENED and
  untested with the patched guard (which now accepts both state names).
- The temp-mail `registrationBlocked` refusals at completion remain valid
  data points; those passed confirm-otp before the rename was observed and
  were refused at the completion step itself.

## 2026-12-08 — post-creation age-verification wall (`ccv_required`)

A fresh-gmail signup (adult DOB, same pure-HTTP stack, a fresh proxy-provider
exit) created its Meta account cleanly (send-otp/confirm-otp/completion all
200, frl session minted) but the muse bootstrap hop chain landed on
`https://muse.ai/access/verification` instead of `/access/disclosure`, so
activation could not resolve and the task ended `partial`
(`registered=true`, `verified=false`). The page's flight payload carries:

    resolvedDestination: "activation"
    ccvStatus: "ccv_required"
    waitlistStatus: "waitlisted"
    hasHatchAccess: true, isGeoGated: false
    inviteCodeEntryAvailable: false
    ageVerificationMethods: ["CREDIT_CARD","FACEBOOK","INSTAGRAM"]
    ageVerificationLayout: "METHOD_SELECTOR"

Observations, no conclusions beyond them:

- This is an age-assurance step (`ccv`), not the earlier
  `registrationBlocked` completion refusal; it appears AFTER successful
  account creation, inside the muse access funnel.
- First sighting: neither 2026-12-05 lifecycle account hit it. Whether it
  is a fresh rollout, sampling, or triggered by signup/IP signals is
  unknown. One data point only.
- Effect on the chain: everything muse-side that needs the activated app
  (invite redeem, own-code mint) is unreachable while the wall stands;
  `inviteCodeEntryAvailable: false`.
- Effect on Meta-side hardening: none observed so far — Accounts Center
  SSO and contact-point mutations operate independently of the muse
  funnel and completed normally for the same account (TOTP enable, spare
  confirm, registration-email release). The forgot-password nonce
  mystery is RESOLVED (same day, browser reverse): the server split the
  recovery flow — `handle-forgot-password` no longer dispatches mail; a
  new `/api/reset-password/send-nonce/` call does (see
  `docs/login.md` §5.1). Mail delivery was never failing; the dispatch
  call was missing from the recipe. Both mailboxes were silent because
  nothing was ever sent.
- The three offered methods (card, Facebook, Instagram) all involve user
  credentials/assets outside this tool's scope; the tool will not automate
  them.
