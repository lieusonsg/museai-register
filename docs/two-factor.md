# Accounts Center 2FA (TOTP) — protocol reference

Reverse-engineered from live traffic on `accountscenter.meta.com` (2026-12-05),
captured in Camoufox while a real account (`<lab-mailbox>@gmail.com`, created by
this tool's pure-HTTP registration flow) enabled, added, and removed TOTP
seeds. The full first-time enable chain was then re-implemented and verified
end-to-end over pure HTTP (curl_cffi, Chrome 152 identity) using only the
credentials the registration flow stores — no browser, no authenticator app.

All tokens, seeds, cookies below are placeholders. Never commit real values.

## 1. Entry and session

The Muse settings 「Metaアカウント」 row calls
`window.open("https://accountscenter.meta.com/", "_blank", "noopener")` — a
bare URL, no handoff parameters. Authentication is purely cookie SSO:

- The registration flow's `auth.meta.com` cookies (`datr`, `fs`) carry the FRL
  device session established during hatch bootstrap.
- `GET https://accountscenter.meta.com/password_and_security/two_factor` with
  those cookies triggers an SSO redirect hop that mints
  `.accountscenter.meta.com` `datr` + `fs` and returns the **authenticated**
  page (contains the account email and `IS_FRL_USER:1`).
- The page HTML embeds everything needed for GraphQL:
  - `fb_dtsg`  — `["DTSGInitData",[],{"token":"<FB_DTSG>"`
  - `lsd`      — `["LSD",[],{"token":"<LSD>"`
  - `av`       — `"NON_FACEBOOK_USER_ID":"<ACTOR_ID>"`
  - `account_id` — `"profile_identifier":"<ACCOUNT_ID>"` (relay prefetch payload)
  - `hsi`      — `"hsi":"<HSI>"`
- `actor_id` (av) is the datr-linked device actor; `account_id` is the FRL
  account. They differ. Mutations take both.

## 2. Transport

Single endpoint: `POST https://accountscenter.meta.com/api/graphql/`,
form-encoded (`application/x-www-form-urlencoded`).

Required headers:

```
content-type: application/x-www-form-urlencoded
x-fb-friendly-name: <same as fb_api_req_friendly_name form field>
x-fb-lsd: <LSD>
x-asbd-id: 359341
origin / referer / sec-fetch-* like a same-origin XHR
```

Minimal working form set (verified; `__dyn/__csr/__hsdp/__hblp/__sjsp/__s`,
`ps_l`/`ps_n` cookies are NOT required):

```
av, __user=0, __a=1, __req=<short base36>, dpr=1, __ccg=EXCELLENT,
__rev=1057531129, __hsi=<HSI>, __comet_req=8,
fb_dtsg, jazoest, lsd,
__spin_r=1057531129, __spin_b=trunk, __spin_t=<unix now>, __jssesw=1,
__crn=comet.fx.accounts_center.security.two_factor,
qpl_active_flow_ids=241970459,
fb_api_caller_class=RelayModern,
fb_api_req_friendly_name=<name>, server_timestamps=true,
variables=<json>, doc_id=<id>,
fb_api_analytics_tags=["qpl_active_flow_ids=241970459"]
```

`jazoest = 20000 + sum(ord(c) for c in fb_dtsg)` — verified against two
captured pairs. (The `+2365` variant known from facebook.com does NOT hold
here.)

Responses are prefixed `for (;;);` (anti-XSSI) — strip before `json.loads`.
Success responses still come back as `content-type: text/html`.

## 3. Call inventory

| friendly_name | doc_id | role |
|---|---|---|
| FXAccountsCenterTwoFactorStartRootQuery | `28496391756646646675` | landing state (identities, is_two_factor_enabled) — **returns 1357031 from curl_cffi; do not use** |
| FXAccountsCenterTwoFactorSelectMethodDialogQuery | `27911757155160455` | first-time method picker (UI only, skippable over HTTP) |
| FXAccountsCenterTwoFactorSettingsDialogQuery | `38191003250546188` | method inventory when 2FA already on |
| FXAccountsCenterTwoFactorSettingsTOTPManagerDialogQuery | `25960508096941189` | **state + seed list; use this instead of StartRoot** |
| FXAccountsCenterTwoFactorTOTPQRCodeDialogQuery | `34225209650459057` | QR dialog strings; response carries `totp_key_data` |
| useFXSettingsTwoFactorGenerateTOTPKeyMutation | `9634936833259775` | **mint a new TOTP seed** |
| FXAccountsCenterTwoFactorTOTPNameDialogQuery | `26523295850627965` | naming dialog strings |
| useFXSettingsTwoFactorRenameTOTPKeyMutation | `34673957125582237` | rename a seed |
| FXAccountsCenterTwoFactorConfirmCodeDialogQuery | `26277751381877270` | confirm-code dialog strings |
| useFXSettingsTwoFactorAddTOTPKeyMutation | `24502031332719008` | **activate a seed with a code** |
| FXAccountsCenterTwoFactorOutroDialogQuery | `40818031931129633` | completion screen |
| useFXSettingsTwoFactorRemoveTOTPKeyMutation | `9546515282110772` | delete a seed |
| SecuredActionLoadAndMaybeChallengeMutation | `28194500470179954` | re-auth gate; returned `maybe_challenge: null` (no challenge) |

Common query variables: `{"account_id":"<ACCOUNT_ID>","account_type":"FRL","interface":"FRL_WEB"}`.

## 4. Verified first-time enable recipe (pure HTTP)

1. `GET /password_and_security/two_factor` with stored registration cookies →
   parse `FB_DTSG/LSD/ACTOR_ID/ACCOUNT_ID/HSI`.
2. TOTPManager query → expect `is_two_factor_enabled` false, `totp_seeds: []`.
3. GenerateTOTPKey, variables:
   ```json
   {"input":{"actor_id":"<ACTOR_ID>","client_mutation_id":"<uuid4>",
             "account_id":"<ACCOUNT_ID>","account_type":"FRL",
             "device_id":"device_id_fetch_datr","fdid":"device_id_fetch_datr"}}
   ```
   Response `data.xfb_two_factor_generate_totp_key.totp_key`:
   `{key_id, key_text ("XXXX XXXX XXXX XXXX" base32), qr_code_uri (data: PNG)}`.
   **The raw seed is returned in clear.** `device_id_fetch_datr` is a literal
   placeholder — the server derives the device from the `datr` cookie.
4. Compute a 6-digit TOTP locally from `key_text` (RFC 6238).
5. AddTOTPKey, variables:
   ```json
   {"input":{"actor_id":"<ACTOR_ID>","client_mutation_id":"<uuid4>",
             "account_id":"<ACCOUNT_ID>","account_type":"FRL",
             "totp_key_name":"<any>","verification_code":"<computed>",
             "device_id":"device_id_fetch_datr","fdid":"device_id_fetch_datr"}}
   ```
   Response `data.xfb_two_factor_add_totp_key.success: true`.
6. TOTPManager again → `is_totp_enabled: true`, seed listed (first seed is
   auto-named `My Authentication App`).

Verified live result: enable in one pass, `success=true`, state check clean.

## 5. TOTP computation

Standard RFC 6238: base32-decode `key_text` (strip spaces, pad `=`), period
30 s, SHA-1, 6 digits, `counter = floor(unix/30)`.

## 6. Manage path (already enabled)

- additional seed: identical Generate → (optional Rename) → Add chain; wizard
  adds a method-picker query first (UI only).
- rename: `{"input":{...,"method_id":"<KEY_ID>","new_name":"<NAME>","family_device_id":"device_id_fetch_datr"}}`
- remove: same shape as rename (mutation `xfb_two_fac_totp_remove_key`),
  input carries `method_id` of the seed to delete.

## 7. Security observations

- **No re-auth anywhere in the 2FA lifecycle.** The only gate is
  `SecuredActionLoadAndMaybeChallengeMutation`, which answered
  `maybe_challenge: null` for an authenticated session — no password, no
  existing TOTP code, no email OTP.
- The raw TOTP seed is handed to the client at generation time, so a pure-HTTP
  client can own the second factor end-to-end without any authenticator app.
- Removing the last TOTP seed turns 2FA off (state returns to first-time).

## 8. Gotchas

- `TwoFactorStartRootQuery` → error `1357031` when sent from curl_cffi even
  with an otherwise fully working param set. Use TOTPManager for state.
- `jazoest` uses the `20000` constant here (see §2).
- The SSO hop only mints accountscenter cookies on a real navigation (GET with
  redirects); the final response sets only `locale`.
- The Muse app's one-tap login rotates `hatch_sess`; the stored muse session in
  the credential store goes stale after a browser login. Accounts Center does
  not depend on `hatch_sess`, only on the Meta-side cookies.

## 9. Status

- Validated end-to-end by a scratch script (`enable_2fa.py`, temp lab dir) on
  the lab account — enable verified twice (first-time and after cleanup).
- NOT yet folded into the app. Natural integration point: an optional
  post-verification step in `app/service.py` that runs the recipe and stores
  `key_text`/`key_id` in the encrypted credential store.
- Unknowns worth one more probe eventually: recovery-codes generation query,
  SMS method flow, and whether `SecuredAction` starts challenging after
  suspicious-IP patterns.
