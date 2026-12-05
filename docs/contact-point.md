# Accounts Center contact point (email) — protocol reference

Reverse-engineered from live traffic on `accountscenter.meta.com` (2026-12-05),
captured while a real account (`<lab-mailbox>@gmail.com`, created by this tool's
pure-HTTP registration flow) added and verified an extra email in the browser.
The full add → verify chain was then re-implemented and verified end-to-end
over pure HTTP (curl_cffi, Chrome 152 identity) using only the credentials the
registration flow stores — no browser — including automatic OTP retrieval from
a programmatic mailbox.

All mailbox addresses, codes and tokens below are placeholders. Never commit
real values.

## 1. Entry and session

Identical to the 2FA flow (`docs/two-factor.md` §1): cookie SSO via the
registration flow's `auth.meta.com` cookies, tokens parsed from any
authenticated page HTML (`FB_DTSG / LSD / ACTOR_ID / HSI` at the same regex
anchors). The contact-point surface does not need `account_id` — every input
below is session-derived.

## 2. Transport

Same endpoint and param style as the 2FA flow, with two differences observed
in the live capture:

- `__crn` is `comet.fx.accounts_center.contact_points_v2` (not
  `...security.two_factor`)
- the browser sent no `qpl_active_flow_ids` / `fb_api_analytics_tags` here;
  the rest of the proven minimal set is unchanged and sufficient.

`__rev` moved to `1057536656` between the two captures; both values were
accepted, so it is not tightly checked. `jazoest = 20000 + sum(ord(c) for c
in fb_dtsg)` was re-confirmed on a third independent token pair.

## 3. Call inventory

| friendly_name | doc_id | role |
|---|---|---|
| FXAccountsCenterUnifiedContactPointRootQuery | `26526896596904983` | **state: list contact points + default** |
| FXAccountsCenterUnifiedAddContactPointQuery | `26737353889272805` | add-dialog strings (UI only, skippable over HTTP) |
| FXAccountsCenterUnifiedAddContactPointMutation | `8929017267200363` | **register a new email; OTP goes to it** |
| FXAccountsCenterUnifiedVerifyContactPointQuery | `34458544817123359` | verify-dialog strings (UI only) |
| FXAccountsCenterUnifiedVerifyContactPointMutation | `33295109726800304` | **submit the OTP; email becomes CONFIRMED** |
| FXAccountsCenterUnifiedContactPointDetailQuery | `26184826201138780` | per-email detail screen (UI only; note it takes `contact_point_id` + `two_factor_enabled` as inputs) |
| FXAccountsCenterUnifiedDeleteContactPointMutation | `9412959315500210` | **remove an email** |
| useFXSettingsUpdateReviewTimesMutation | `38808976988746223` | automatic "reviewed" ping the page fires — noise |

Root query response shape (differs from the 2FA queries — note where the list
lives): `data.fxcal_settings.node.{content, all_contact_points,
read_default_contact_point}`. `all_contact_points[]` carries
`contact_point_type / normalized_contact_point / contact_point_id /
contact_point_status`. `contact_point_id` is base64 of the normalized address —
an echo, not a capability.

## 4. Verified add-email recipe (pure HTTP)

1. `GET /password_and_security` with stored registration cookies → parse
   `FB_DTSG/LSD/ACTOR_ID/HSI`.
2. Root query, variables `{"interface":"FRL_WEB"}` → current list, default.
3. Add mutation, variables:
   ```json
   {"country":"JP","contact_point":"<NEW_EMAIL>","contact_point_type":"EMAIL",
    "family_device_id":"device_id_fetch_datr",
    "client_mutation_id":"mutation_id_<unix_ms>"}
   ```
   Response `data.xfb_add_feta_contact_point`: `success:true`,
   `add_cp_result` success, `auto_conf_result:null`,
   `normalized_contact_point` echo. **No `actor_id`/`account_id` in the
   input**; `client_mutation_id` is `mutation_id_<unix_ms>` here (NOT uuid4
   as in the 2FA mutations); the `device_id_fetch_datr` literal placeholder
   is reused.
4. Retrieve the OTP from the new mailbox (see §5).
5. Verify mutation, variables:
   ```json
   {"contact_point":"<NEW_EMAIL>","contact_point_type":"EMAIL",
    "pin_code":"<OTP_6_DIGITS>","family_device_id":"device_id_fetch_datr",
    "client_mutation_id":"mutation_id_<unix_ms>",
    "contact_point_source":"fx_settings"}
   ```
   Response `data.xfb_verify_feta_contact_point`: `success:true`,
   `error_code:0`, `verified_contact_point_nonce:null`.
6. Root query again → new entry `CONFIRMED`, and **`read_default_contact_point`
   has flipped to the new email** (observed on both manual and pure-HTTP adds).

Verified live twice: manual browser add, and a fully unattended pure-HTTP run
(state → add → OTP poll → verify → state) on the same account.

## 5. OTP side-channel (programmatic mailbox)

The lab's tempmail provider exposes a no-auth JSON API used to satisfy step 4:

- `GET /emails/{emailAddress}` → `{success, result:[{id, from_address,
  subject, received_at, ...}]}` — mailbox exists implicitly, no creation call,
  ~12 h retention.
- `GET /inbox/{emailId}` → full message; body fields are `text_content` and
  `html_content` (not `body`/`text`).

Meta's OTP mail arrives from `notification@email.meta.com` within seconds,
Japanese body, code as plain text (`認証コード` on the line above it).
Extraction that held in practice: first `\b\d{6}\b` in `text_content` — the
additional 6-digit numbers further down are tracking-pixel URLs, not codes.
The mail also embeds an `auth.meta.com/collect/` tracking beacon; treat it as
evidence, never follow it.

## 6. Remove path (verified in browser)

Clicking an email opens the detail screen (`ContactPointDetailQuery` — UI
only), then 削除 fires one mutation, variables:

```json
{"contact_point_id":"<BASE64_OF_NORMALIZED_EMAIL>","contact_point_type":"EMAIL",
 "client_mutation_id":"mutation_id_<unix_ms>",
 "family_device_id":"device_id_fetch_datr"}
```

Response `data.xfb_delete_feta_contact_point`: `success:true`,
`error_code:0`. Over pure HTTP, take `contact_point_id` from the root query
rather than computing the base64 yourself — it is an exact echo of
`normalized_contact_point`, and the server's normalization is authoritative.

Verified both ways: manually in the browser by deleting the account's
**original registration email** (accepted with no re-auth and no error; the
two newer emails remained), and over pure HTTP by removing one of the added
tempmail addresses (`success:true`, state re-checked afterwards).
`jazoest` re-confirmed on the fourth token pair during this capture.

## 7. Security observations

- **Adding + confirming an email requires no re-auth of any kind** — no
  password, no existing TOTP, no SecuredAction. The only gate is the OTP sent
  to the new address itself, so whoever can read one mailbox on an accepted
  domain can attach it. A pure-HTTP client that already reads mailboxes (as
  the registration flow does) owns the whole chain.
- **The default contact point silently flips to the newest confirmed email**
  (observed twice). Notifications and recovery routing follow it.
- The 12 h auto-cleanup of the tempmail side means the added address becomes
  dead mail after retention — fine as a throwaway spare, but it then sits on
  the account as a confirmed (eventually unreachable) contact point.

- **Removing an email has no re-auth gate either** — not even for the
  original registration address. Combined with add, a session holder can
  fully swap an account's contact-point set unchallenged.
- **Mailbox recycling**: because the original registration email can be
  removed cleanly, the address is free at the Accounts Center layer and can
  be pointed at a fresh registration. Whether the registration endpoint
  accepts a previously-used mailbox without cooldown is a separate question —
  untested (see the refusal investigation doc before assuming).

## 8. Gotchas

- Response walk for the root query: the list is under `node`, sibling of
  `content` — not inside `content` (cost one debugging round).
- The verify-dialog query returns the literal string
  `NORMALIZED_CP_PLACEHOLDER` where the address should be interpolated — a
  server-side string bug, harmless because the dialog is UI-only.
- `country:"JP"` is sent for EMAIL too (client locale artifact); accepted.
- Same `for (;;);` prefix, same `x-fb-lsd` / `x-fb-friendly-name` /
  `x-asbd-id: 359341` header trio as the 2FA flow.

## 9. Status

- Add chain validated end-to-end by a scratch script (`add_email.py`, temp
  lab dir) on the lab account: add → tempmail OTP → verify → CONFIRMED,
  unattended.
- Remove path verified both ways: captured live (browser) with the original
  registration email as the subject, then executed over pure HTTP on an added
  tempmail address — `remove` mode in the scratch script, state re-checked.
- NOT yet folded into the app. Natural integration point: an optional
  post-verification step in `app/service.py` (same decision pending as the
  2FA recipe), attaching a programmatic mailbox as a spare contact point and
  storing nothing extra beyond the address.
- Unknowns worth one more probe eventually: change-default mutation, the
  phone-number variant, and re-registration acceptance of a recycled
  mailbox.
