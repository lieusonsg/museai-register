# Muse.ai re-login (email OTP + TOTP) — protocol reference

Reverse-engineered from a live capture (2026-12-05, fresh Camoufox, fresh
proxy ssid, zero stored cookies) of a manual login, then re-implemented and
verified end-to-end over pure HTTP (curl_cffi, Chrome 152 identity) with zero
human input — OTP pulled from the programmatic mailbox, TOTP computed locally
from the seed this tool minted at enable time.

All addresses, codes, tokens below are placeholders. Never commit real values.

## 1. What login actually is

There is **no password step**. `send-otp` answers
`password_login_available: false` for FRL accounts — the entire credential is:

1. control of a confirmed **contact point** (mailbox), and
2. the **TOTP seed** (or recovery codes).

The flow runs on the same `muse.ai` native API the registration flow already
drives. New endpoint vs registration: `/api/auth/native/two-factor`.

```
GET  muse.ai/                       AYMH chain (curl gets datr/ig_did only)
POST /api/auth/native/restart       -> csrf_token (registration tool already does this)
POST /api/auth/native/send-otp      {"contact_point":EMAIL,"region":"JP"}
     -> {"flow":"login","has_muse_account":true,"registration_state":"otp_sent"}
     [poll mailbox for notification@email.meta.com -> 6-digit code]
POST /api/auth/native/confirm-otp   {"otp_code":CODE,"remember_device":true,
                                     "supports_muse_link_transparency":true,
                                     "security_key_related_origins":true}
     -> {"registration_state":"two_factor_required",
         "two_factor_methods":[{method_id,method_type:TOTP,code_length:6},
                               {method_id,method_type:RECOVERY_CODES,code_length:8}]}
POST /api/auth/native/two-factor    {"method_id":<TOTP method_id>,"code":<computed>,
                                     "remember_device":true,
                                     "security_key_related_origins":true}
     -> {"redirect_to":"/","auth_meta_session":{"frl_access_token":TOKEN,
                                                "frl_account_id":ACCOUNT_ID}}
POST auth.meta.com/hatch/session/bootstrap/  (form: frl_access_token) -> 200
     [is_live: GET /api/hatch/invite -> 200]
```

The `two-factor` response itself sets the fresh `hatch_sess` (30 d) and
`__Host-hatch_one_tap` (90 d), and clears every `hatch_native_auth_*` cookie.

## 2. Transport notes

- Same header trio as registration on every native call:
  `x-hatch-csrf-token` (from `restart`), `x-hatch-waterfall-id`,
  `x-hatch-caa-reg-entry-point: login_home`.
- **One `waterfall-id` for the whole flow.** The browser reuses a single UUID
  across send-otp → confirm-otp → two-factor. Generating a fresh UUID per
  call yields `400 invalidTwoFactorState` at the two-factor step — the
  challenge is bound to the waterfall. This is the one trap that cost a
  debugging round.
- The AYMH redirect chain mints `hatch_native_auth_*` cookies in a real
  browser but **not** for curl_cffi (verified with full navigation headers);
  `restart()` supplies the csrf token for the HTTP client instead, and is
  harmless for login (server classifies by contact point: `flow: login`).
- Server-side flow detection is at `send-otp`: an existing account returns
  `has_muse_account: true, flow: login` — the same endpoint registration
  uses for a fresh mailbox.

## 3. Second factor selection

`confirm-otp` lists every usable method with ids; pick `method_type: TOTP`
and submit a locally computed code (RFC 6238, see `docs/two-factor.md` §5).
The list also exposes `RECOVERY_CODES` (`code_length: 8`) — a fallback
login path when the seed is lost, if the codes were ever printed.

## 4. Scratch-script verification

`login.py` (temp lab dir) ran the full chain unattended on the lab account:
send-otp → mailbox poll (first poll, <5 s) → confirm-otp → locally computed
TOTP accepted first try → `frl_access_token` + fresh `hatch_sess` → bootstrap
200 → `invite` 200. Restart-from-zero re-login is therefore proven with only
owned assets: a readable contact point and the TOTP seed.

Caveat for "later": the tempmail side has ~12 h mail retention. The address
kept receiving after that in practice is untested — for durable re-login,
attach a long-lived mailbox as an extra confirmed contact point first
(`docs/contact-point.md`), or keep the recovery codes.

## 5. Password (re)creation via forgot-password

Meta offers **no direct "create password"** for a passwordless FRL account —
the only UI path is `https://auth.meta.com/forgot_password/` (linked from
Accounts Center as パスワードを忘れた場合). Captured live 2026-12-05; classic
form-encoded FB endpoints on auth.meta.com (same `fb_dtsg/lsd/jazoest`
param family; `jazoest = sum+20000` confirmed on three more token pairs
here, 9 verifications total across both domains):

1. `POST /api/reset-password/handle-forgot-password/`
   `contact_point=<EMAIL>` (+ `caa_event_flow=account_recovery`,
   `waterfall_id`) → server emails an **8-digit** nonce (login OTP is 6).
2. `POST /api/reset-password/validate-nonce/`
   `contact_point`, `is_contact_point_encrypted=false`, `nonce=<8_DIGITS>` →
   returns `account_selector_data[].encrypted_account_id` — **required** by
   the next call.
3. `POST /api/reset-password/update-password/`
   `contact_point`, `encrypted_account_id` (from step 2), `nonce`,
   `stay_logged_in=true`,
   `new_password=#PWD_BROWSER:5:<unix_ts>:<base64 blob>` — see below.
   Response: password is set **and the server
   immediately starts a login**, returning
   `login_response.two_factor_data.first_factor_nonce` + method list.

**The `#PWD_BROWSER:5` envelope** (reversed from `EnvelopeEncryption.js`,
proven by a browser→Python round-trip decrypt and then accepted by the
server): page ships `"keyId":28,"publicKey":"<64 hex>"` (raw X25519).
Generate a random AES-256 key; NaCl-sealed-box it to the public key
(80 bytes); AES-256-GCM-encrypt the password with a **zero 12-byte IV and
AAD = the timestamp in ASCII**; layout
`[0x01][keyId][LE16(80)][sealed 80][GCM tag 16][GCM ct]`; prefix
`#PWD_BROWSER:5:<ts>:<base64>`. Python needs only `pynacl` +
`cryptography`.

**Transport keys for this surface** (all found the hard way):
- the stored `auth.meta.com` **`fs` cookie makes the server embed a live
  `fb_dtsg` in the forgot-password HTML** — without it the token is empty
  and the endpoints answer `1357005`/`1357004`. Registration-flow cookies
  already carry `fs`.
- headers `x-fb-lsd`, `x-asbd-id: 359341`, `x-fb-entry-nonce` (8 random
  chars) on every call;
- `jazoest = 20000 + charsum(fb_dtsg)`; on the dtsg-less login surface
  (`login-email-otp/*`, `otp-login`) the same formula over **`lsd`** holds
  (verified 22191) and those calls run without `fb_dtsg`.
4. `POST /api/two_fac_login/`
   `account_id`, `first_factor_nonce` (from step 3), `two_fac_code=<TOTP>`,
   `is_post_reset_redirect=true` → confirmed login (`confirmed:true`,
   full `spi_account` profile).
5. `POST /login/device-based/create/` with `account_cuid` → `success:false`
   (silent no-op on this account; not on the critical path).

After creation, `send-nonce` on the login surface answers
`is_passwordless: false` — the account is no longer passwordless. Whether
muse.ai's native `password_login_available` also flips to true is not yet
re-observed (the follow-up login in this capture used the email-OTP path:
`check-contact-point-availability` → `login-email-otp/send-nonce`
(`source_app_id=156749723264603`) → `otp-login` → `two_fac_login` —
same first_factor_nonce mechanism as above).

### 5.1 Flow change observed 2026-12-08 (send-nonce split)

Meta split the recovery dispatch out of `handle-forgot-password`. The
browser walk-through (captured with bodies) showed:

1. `handle-forgot-password` (plaintext contact point) now only *resolves*
   the account. Its payload adds `initiate_view_data.all_cps[]` — the
   eligible contact points, each as `{encrypted_cp, display_cp, cp_type,
   is_user_entered_cp}` — plus `is_upr_eligible` and
   `should_send_code_for_skipped_picker`. **No mail is dispatched here.**
2. NEW step `POST /api/reset-password/send-nonce/` with
   `contact_point=<encrypted_cp>` and `is_contact_point_encrypted=true`
   (same `waterfall_id`, same lsd/jazoest/entry-nonce headers) performs
   the dispatch. Response is an empty payload `{}`.
3. `validate-nonce` and `update-password` now also take the
   `encrypted_cp` + `is_contact_point_encrypted=true` form.
   `validate-nonce` still returns `account_selector_data[0].
   encrypted_account_id`; `update-password` still returns
   `login_response.confirmed`, `first_factor_nonce` and a fresh
   `dtsgToken`.
4. `two_fac_login` is unchanged but must carry the fresh `dtsgToken`
   from `update-password` as `fb_dtsg` (jazoest recomputed over it).

Symptom of the old recipe against the new server: `handle-forgot-password`
returns 200 + `account_cuid` yet no mail ever arrives anywhere — the
dispatch call was simply never made. `app/hardening.set_password` now
detects `all_cps[]`, performs the `send-nonce` call and switches the
downstream submissions to the encrypted form (`_recovery_contact`);
responses without `all_cps` keep the legacy plaintext path.

## 6. Status

- Login validated end-to-end, unattended, from a clean session (new
  cookies, new exit IP) — the exact "log back in months later" scenario.
- Password creation validated over pure HTTP too (`set_password.py`,
  temp lab dir): page (fs→fb_dtsg) → handle-forgot-password → mailbox
  nonce → validate-nonce → update-password with the Python-built envelope
  → two_fac_login, all `success`/`confirmed` in one unattended pass.
- NOT folded into the app. Natural shape: a `login` mode next to the
  registration service that takes stored credentials (contact point + seed)
  and refreshes `hatch_sess`, plus an optional password-set step.
- Unknowns: recovery-codes retrieval endpoint (the login side only *uses*
  them), whether `remember_device` cookies skip the OTP step on a known
  device, and whether password login becomes available on muse.ai after a
  password exists.
