"""Optional post-verification account hardening, pure HTTP.

Recipes reversed from live traffic (2026-12-05) and documented in
``docs/two-factor.md``, ``docs/contact-point.md`` and ``docs/login.md``:

- ``enable_totp``      Accounts Center first-time TOTP enable; the raw seed
                       comes back in the clear and is stored by the caller.
- ``add_spare_email``  attach + confirm another contact point; the OTP goes
                       to the new mailbox and is fetched via a callable.
- ``set_password``     the forgot-password chain on auth.meta.com, including
                       the ``#PWD_BROWSER:5`` client-side envelope (NaCl
                       sealed box over a random AES-256-GCM key, zero IV,
                       AAD = timestamp ASCII; keyId/publicKey embedded in the
                       page HTML).

Every step talks over the *live registration session* (its auth.meta.com
cookies drive the Accounts Center SSO). Failures raise ``HardeningError``;
callers must treat them as best-effort and never fail a verified account.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import string
import struct
import time
from urllib.parse import quote
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from nacl.public import PublicKey, SealedBox

ACCOUNTS_CENTER = "https://accountscenter.meta.com"
AUTH_META = "https://auth.meta.com"

_DOC_TOTP_MANAGER = "25960508096941189"
_DOC_GENERATE = "9634936833259775"
_DOC_ADD = "24502031332719008"
_DOC_CP_ROOT = "26526896596904983"
_DOC_CP_ADD = "8929017267200363"
_DOC_CP_VERIFY = "33295109726800304"
_DOC_CP_DELETE = "9412959315500210"
_QPL_FLOW_2FA = "241970459"
_REVISION = "1057536656"
_ASBD = "359341"

_ENVELOPE_ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


class HardeningError(RuntimeError):
    def __init__(self, step, message):
        super().__init__(message)
        self.step = step


def quiet(message, kind="info"):  # default sink keeps the module dependency-free
    return None


def jazoest(token):
    """Meta's checksum: 20000 + charsum(fb_dtsg) — or of lsd when no dtsg."""
    return str(sum(ord(char) for char in token) + 20000)


def totp(key_text, at=None):
    """RFC 6238, 6 digits, SHA-1, 30 s over a base32 ``key_text``."""
    clean = "".join(key_text.split()).upper()
    clean += "=" * ((8 - len(clean) % 8) % 8)
    seed = base64.b32decode(clean)
    counter = int(at if at is not None else time.time()) // 30
    digest = hmac.new(seed, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1000000:06d}"


def generate_password(length=20):
    alphabet = string.ascii_letters + string.digits
    body = "".join(secrets.choice(alphabet) for _ in range(length))
    return f"Mp{body}!7"


def pwd_browser_envelope(pub_hex, key_id, password, ts_text):
    """Meta EnvelopeEncryption v5 (see module docstring)."""
    public = PublicKey(bytes.fromhex(pub_hex))
    aes_key = os.urandom(32)
    sealed = SealedBox(public).encrypt(aes_key)  # 32B ephemeral + box = 80B
    ct_tag = AESGCM(aes_key).encrypt(b"\x00" * 12, password.encode(), ts_text.encode())
    tag, ciphertext = ct_tag[-16:], ct_tag[:-16]
    envelope = (
        bytes([1, key_id & 0xFF])
        + len(sealed).to_bytes(2, "little")
        + sealed
        + tag
        + ciphertext
    )
    return f"#PWD_BROWSER:5:{ts_text}:{base64.b64encode(envelope).decode()}"


def _html(session, url, attempts=5, delay=5.0):
    """GET an HTML page, retrying while the SSO backend catches up.

    A freshly registered account's Accounts Center SSO can answer 404 or
    bounce to /login for a short window after creation; both are transient
    from the registration session's own IP.
    """
    last = None
    for attempt in range(attempts):
        response = session.get(
            url,
            headers={
                "accept": "text/html,application/xhtml+xml",
                "accept-language": "ja-JP,ja;q=0.9",
            },
        )
        landed_on_login = "/login" in str(getattr(response, "url", ""))
        if response.status_code == 200 and not landed_on_login:
            return response.text
        last = f"{response.status_code}" + (" (login redirect)" if landed_on_login else "")
        if attempt + 1 < attempts:
            time.sleep(delay)
    raise HardeningError("page_unavailable", f"{url} returned {last}")


def _tokens(html):
    def find(pattern, label):
        match = re.search(pattern, html)
        if not match:
            raise HardeningError("tokens_missing", f"{label} not found in page HTML")
        return match.group(1)

    # account_id is only embedded on some page renders (the two_factor
    # subpage carries it; the password_and_security root sometimes does
    # not). Callers that need it must check — contact-point operations
    # never do. Observed live 2026-12-05.
    account_id = re.search(r'"profile_identifier":"(\d+)"', html)
    return {
        "fb_dtsg": find(r'\["DTSGInitData",\[\],\{"token":"([^"]+)"', "fb_dtsg"),
        "lsd": find(r'\["LSD",\[\],\{"token":"([^"]+)"', "lsd"),
        "av": find(r'"NON_FACEBOOK_USER_ID":"(\d+)"', "actor id"),
        "hsi": find(r'"hsi":"(\w+)"', "hsi"),
        "account_id": account_id.group(1) if account_id else None,
    }


def _form(params):
    return "&".join(f"{k}={quote(str(v), safe='')}" for k, v in params.items())


def _post_json(session, url, params, headers, error_step):
    response = session.post(url, headers=headers, data=_form(params))
    text = response.text
    if text.startswith("for (;;);"):
        text = text[len("for (;;);"):]
    try:
        payload = json.loads(text) or {}
    except ValueError:
        raise HardeningError(error_step, f"{url} returned unparseable body") from None
    if response.status_code != 200 or payload.get("error"):
        raise HardeningError(
            error_step, f"{url} -> {response.status_code} {str(payload.get('error'))[:120]}"
        )
    return payload


def _ac_gql(session, token, friendly, variables, doc_id):
    params = {
        "av": token["av"], "__user": "0", "__a": "1", "__req": secrets.token_hex(2),
        "dpr": "1", "__ccg": "EXCELLENT", "__rev": _REVISION, "__hsi": token["hsi"],
        "__comet_req": "8", "fb_dtsg": token["fb_dtsg"], "jazoest": jazoest(token["fb_dtsg"]),
        "lsd": token["lsd"], "__spin_r": _REVISION, "__spin_b": "trunk",
        "__spin_t": str(int(time.time())), "__jssesw": "1",
        "__crn": "comet.fx.accounts_center.security.two_factor",
        "qpl_active_flow_ids": _QPL_FLOW_2FA,
        "fb_api_caller_class": "RelayModern",
        "fb_api_req_friendly_name": friendly, "server_timestamps": "true",
        "variables": json.dumps(variables, separators=(",", ":")),
        "doc_id": doc_id,
        "fb_api_analytics_tags": f'["qpl_active_flow_ids={_QPL_FLOW_2FA}"]',
    }
    headers = {
        "content-type": "application/x-www-form-urlencoded",
        "accept": "*/*", "accept-language": "ja-JP,ja;q=0.9",
        "x-fb-friendly-name": friendly, "x-fb-lsd": token["lsd"], "x-asbd-id": _ASBD,
        "origin": ACCOUNTS_CENTER,
        "referer": ACCOUNTS_CENTER + "/password_and_security/two_factor",
        "sec-fetch-dest": "empty", "sec-fetch-mode": "cors", "sec-fetch-site": "same-origin",
    }
    return _post_json(
        session, ACCOUNTS_CENTER + "/api/graphql/", params, headers, friendly
    )


def _totp_state(session, token):
    payload = _ac_gql(
        session, token, "FXAccountsCenterTwoFactorSettingsTOTPManagerDialogQuery",
        {"account_id": token["account_id"], "account_type": "FRL", "interface": "FRL_WEB"},
        _DOC_TOTP_MANAGER,
    )
    node = (((payload.get("data", {}) or {}).get("fxcal_settings", {}) or {})
            .get("node", {}) or {})
    data = node.get("two_factor_data_v2", {}) or {}
    return data.get("is_totp_enabled"), data.get("totp_seeds") or []


def enable_totp(session, emit=quiet):
    """Enable the first TOTP seed; returns {"totp_key_id", "totp_seed"}."""
    html = _html(session, ACCOUNTS_CENTER + "/password_and_security/two_factor")
    token = _tokens(html)
    if not token["account_id"]:
        raise HardeningError(
            "tokens_missing", "two_factor page lacks profile_identifier"
        )
    enabled, _seeds = _totp_state(session, token)
    if enabled:
        raise HardeningError("already_enabled", "TOTP is already enabled on this account")
    payload = _ac_gql(
        session, token, "useFXSettingsTwoFactorGenerateTOTPKeyMutation",
        {"input": {
            "actor_id": token["av"], "client_mutation_id": str(uuid4()),
            "account_id": token["account_id"], "account_type": "FRL",
            "device_id": "device_id_fetch_datr", "fdid": "device_id_fetch_datr",
        }},
        _DOC_GENERATE,
    )
    key = ((payload.get("data", {}) or {}).get("xfb_two_factor_generate_totp_key", {})
           or {}).get("totp_key", {}) or {}
    key_text, key_id = key.get("key_text"), key.get("key_id")
    if not key_text or not key_id:
        raise HardeningError("generate_failed", "server returned no TOTP seed")
    emit("已获取 TOTP 种子，正在用本地计算的一次性代码激活")
    time.sleep(1)
    payload = _ac_gql(
        session, token, "useFXSettingsTwoFactorAddTOTPKeyMutation",
        {"input": {
            "actor_id": token["av"], "client_mutation_id": str(uuid4()),
            "account_id": token["account_id"], "account_type": "FRL",
            "totp_key_name": "Muse Tool", "verification_code": totp(key_text),
            "device_id": "device_id_fetch_datr", "fdid": "device_id_fetch_datr",
        }},
        _DOC_ADD,
    )
    ok = (((payload.get("data", {}) or {}).get("xfb_two_factor_add_totp_key", {})
           or {}).get("success"))
    if ok is not True:
        raise HardeningError("add_failed", "server did not confirm the TOTP code")
    time.sleep(1)
    enabled, seeds = _totp_state(session, token)
    if not enabled or not any(seed.get("id") == key_id for seed in seeds):
        raise HardeningError("state_unconfirmed", "TOTP state did not flip to enabled")
    return {"totp_key_id": key_id, "totp_seed": key_text}


def _cp_gql(session, token, friendly, variables, doc_id):
    params = {
        "av": token["av"], "__user": "0", "__a": "1", "__req": secrets.token_hex(2),
        "dpr": "1", "__ccg": "EXCELLENT", "__rev": _REVISION, "__hsi": token["hsi"],
        "__comet_req": "8", "fb_dtsg": token["fb_dtsg"], "jazoest": jazoest(token["fb_dtsg"]),
        "lsd": token["lsd"], "__spin_r": _REVISION, "__spin_b": "trunk",
        "__spin_t": str(int(time.time())), "__jssesw": "1",
        "__crn": "comet.fx.accounts_center.contact_points_v2",
        "fb_api_caller_class": "RelayModern",
        "fb_api_req_friendly_name": friendly, "server_timestamps": "true",
        "variables": json.dumps(variables, separators=(",", ":")),
        "doc_id": doc_id,
    }
    headers = {
        "content-type": "application/x-www-form-urlencoded",
        "accept": "*/*", "accept-language": "ja-JP,ja;q=0.9",
        "x-fb-friendly-name": friendly, "x-fb-lsd": token["lsd"], "x-asbd-id": _ASBD,
        "origin": ACCOUNTS_CENTER, "referer": ACCOUNTS_CENTER + "/password_and_security",
        "sec-fetch-dest": "empty", "sec-fetch-mode": "cors", "sec-fetch-site": "same-origin",
    }
    return _post_json(
        session, ACCOUNTS_CENTER + "/api/graphql/", params, headers, friendly
    )


def add_spare_email(session, email, fetch_otp, emit=quiet):
    """Attach + confirm a spare email; ``fetch_otp()`` returns the 6-digit pin."""
    html = _html(session, ACCOUNTS_CENTER + "/password_and_security")
    token = _tokens(html)
    started = int(time.time())
    payload = _cp_gql(
        session, token, "FXAccountsCenterUnifiedAddContactPointMutation",
        {
            "country": "JP", "contact_point": email, "contact_point_type": "EMAIL",
            "family_device_id": "device_id_fetch_datr",
            "client_mutation_id": f"mutation_id_{int(time.time() * 1000)}",
        },
        _DOC_CP_ADD,
    )
    result = ((payload.get("data", {}) or {}).get("xfb_add_feta_contact_point", {}) or {})
    if result.get("success") is not True:
        raise HardeningError(
            "add_failed", f"contact point rejected: {result.get('error_text')!r}"
        )
    normalized = result.get("normalized_contact_point") or email
    emit(f"备用邮箱已提交，等待其收件箱中的验证码")
    code = fetch_otp(started)
    payload = _cp_gql(
        session, token, "FXAccountsCenterUnifiedVerifyContactPointMutation",
        {
            "contact_point": normalized, "contact_point_type": "EMAIL",
            "pin_code": code, "family_device_id": "device_id_fetch_datr",
            "client_mutation_id": f"mutation_id_{int(time.time() * 1000)}",
            "contact_point_source": "fx_settings",
        },
        _DOC_CP_VERIFY,
    )
    result = ((payload.get("data", {}) or {}).get("xfb_verify_feta_contact_point", {}) or {})
    if result.get("success") is not True or result.get("error_code") not in (None, 0):
        raise HardeningError(
            "verify_failed", f"verification rejected: {result.get('error_text')!r}"
        )
    return normalized


def _recovery_contact(payload):
    """The encrypted email contact from a handle-forgot-password response.

    2026-12-08 flow: the server stopped dispatching the nonce mail at
    handle-forgot-password. It now returns the account's eligible contact
    points (``initiate_view_data.all_cps[]``, each with an ``encrypted_cp``)
    and a separate ``/api/reset-password/send-nonce/`` call performs the
    dispatch. Responses without ``all_cps`` belong to the legacy shape
    (mail already dispatched, plaintext contact accepted downstream).
    """
    body = payload.get("payload") or {}
    for cp in (body.get("initiate_view_data") or {}).get("all_cps") or []:
        if cp.get("cp_type") == "EMAIL_ADDRESS" and cp.get("encrypted_cp"):
            return cp["encrypted_cp"]
    return None


def set_password(session, password, fetch_otp, totp_seed, emit=quiet, email=None):
    """Create a password via the auth.meta.com forgot-password chain.

    ``fetch_otp(started_unix)`` must return the 8-digit email nonce.
    Requires the registration session's auth.meta.com ``fs`` cookie (it
    embeds a live fb_dtsg into the page HTML). ``email`` is the contact
    point to recover (the confirmed spare); when omitted it is read from
    Accounts Center state.
    """
    page = _html(session, AUTH_META + "/forgot_password/")
    lsd = re.search(r'\["LSD",\[\],\{"token":"([^"]+)"', page)
    dtsg = re.search(r'\["DTSGInitData",\[\],\{"token":"([^"]+)"', page)
    key = re.search(r'"keyId":(\d+),"publicKey":"([0-9a-f]{64})"', page)
    if not (lsd and dtsg and key):
        raise HardeningError(
            "page_tokens_missing",
            "forgot-password page lacks lsd/fb_dtsg/pubKey (fs cookie absent?)",
        )
    lsd, dtsg = lsd.group(1), dtsg.group(1)
    key_id, pub_hex = int(key.group(1)), key.group(2)
    entry_nonce = "".join(secrets.choice(_ENVELOPE_ALPHABET) for _ in range(8))
    waterfall = str(uuid4())
    state = {"req": 0, "dtsg": dtsg}

    def call(path, extra):
        state["req"] += 1
        params = {
            "__user": "0", "__a": "1", "__req": format(state["req"], "x"),
            "dpr": "1", "__ccg": "EXCELLENT", "__rev": "1057542508",
            "__comet_req": "1", "fb_dtsg": state["dtsg"],
            "jazoest": jazoest(state["dtsg"]), "lsd": lsd,
            "__spin_r": "1057542508", "__spin_b": "trunk",
            "__spin_t": str(int(time.time())), "__jssesw": "1",
        }
        params.update(extra)
        headers = {
            "content-type": "application/x-www-form-urlencoded",
            "accept": "*/*", "accept-language": "ja-JP,ja;q=0.9",
            "x-fb-lsd": lsd, "x-asbd-id": _ASBD, "x-fb-entry-nonce": entry_nonce,
            "origin": AUTH_META, "referer": AUTH_META + "/forgot_password/",
            "sec-fetch-dest": "empty", "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-origin",
        }
        return _post_json(session, AUTH_META + path, params, headers, path)

    started = int(time.time())
    contact = email or _cp_address(session)
    payload = call("/api/reset-password/handle-forgot-password/", {
        "contact_point": contact, "qpl_join_id": secrets.token_hex(8),
        "caa_event_flow": "account_recovery", "csi": "",
        "event_client_time": f"{time.time():.3f}", "waterfall_id": waterfall,
    })
    if not ((payload.get("payload") or {}).get("account_cuid")):
        raise HardeningError("handle_failed", "handle-forgot-password rejected the address")
    encrypted_cp = _recovery_contact(payload)
    if encrypted_cp:
        # 2026-12-08+: the mail is dispatched by a dedicated send-nonce call
        # carrying the server-issued encrypted contact point.
        call("/api/reset-password/send-nonce/", {
            "contact_point": encrypted_cp, "is_contact_point_encrypted": "true",
            "qpl_join_id": secrets.token_hex(8), "caa_event_flow": "account_recovery",
            "csi": "", "event_client_time": f"{time.time():.3f}",
            "waterfall_id": waterfall,
        })
        submit_cp, encrypted_flag = encrypted_cp, "true"
    else:
        submit_cp, encrypted_flag = contact, "false"
    emit("重置邮件已发送，等待 8 位验证码")
    nonce = fetch_otp(started)
    # Observed live 2026-12-08: a first validate right after the contact-point
    # mutations can answer 3571094 ("The code that you entered is incorrect")
    # even though the nonce value is right — re-dispatching send-nonce and
    # validating the (server-reused) code again succeeds. Retry once.
    selector = encrypted_account_id = None
    for attempt in range(2):
        try:
            payload = call("/api/reset-password/validate-nonce/", {
                "contact_point": submit_cp, "is_contact_point_encrypted": encrypted_flag,
                "nonce": nonce, "qpl_join_id": secrets.token_hex(8),
                "caa_event_flow": "account_recovery", "csi": "",
                "event_client_time": f"{time.time():.3f}", "waterfall_id": waterfall,
            })
        except HardeningError as error:
            if attempt or "3571094" not in str(error):
                raise
            emit("验证码暂未生效，重新发送后重试一次")
            time.sleep(3)
            if encrypted_cp:
                call("/api/reset-password/send-nonce/", {
                    "contact_point": encrypted_cp,
                    "is_contact_point_encrypted": "true",
                    "qpl_join_id": secrets.token_hex(8),
                    "caa_event_flow": "account_recovery", "csi": "",
                    "event_client_time": f"{time.time():.3f}",
                    "waterfall_id": waterfall,
                })
            nonce = fetch_otp(started)
            continue
        selector = ((payload.get("payload") or {}).get("account_selector_data") or [{}])[0]
        encrypted_account_id = selector.get("encrypted_account_id")
        if encrypted_account_id:
            break
        raise HardeningError("nonce_rejected", "validate-nonce returned no account id")
    if not encrypted_account_id:
        raise HardeningError("nonce_rejected", "validate-nonce returned no account id")
    ts = str(int(time.time()))
    blob = pwd_browser_envelope(pub_hex, key_id, password, ts)
    payload = call("/api/reset-password/update-password/", {
        "contact_point": submit_cp, "csi": "",
        "encrypted_account_id": encrypted_account_id,
        "is_contact_point_encrypted": encrypted_flag, "is_parental_consent_flow": "false",
        "native_sso_etoken": "", "new_password": blob, "nonce": nonce,
        "qpl_join_id": secrets.token_hex(8), "stay_logged_in": "true",
        "waterfall_id": waterfall, "caa_event_flow": "account_recovery",
        "event_client_time": f"{time.time():.3f}",
    })
    body = payload.get("payload", {}) or {}
    fresh = ((body.get("login_response") or {}).get("two_factor_data") or {})
    first_factor = fresh.get("first_factor_nonce")
    if body.get("dtsgToken"):
        state["dtsg"] = body["dtsgToken"]
    if not first_factor:
        raise HardeningError("update_failed", "update-password returned no login nonce")
    time.sleep(1)
    payload = call("/api/two_fac_login/", {
        "account_id": str((body.get("login_response") or {}).get("account_id") or ""),
        "csi": "", "first_factor_nonce": first_factor,
        "is_post_reset_redirect": "true", "two_fac_code": totp(totp_seed),
        "waterfall_id": waterfall,
    })
    if (payload.get("payload") or {}).get("confirmed") is not True:
        raise HardeningError("two_factor_failed", "two_fac_login did not confirm")
    return True


def remove_contact_point(session, email, emit=quiet):
    """Remove a confirmed email contact point (base64-id keyed, server-
    normalized). The last remaining contact point can be removed too."""
    html = _html(session, ACCOUNTS_CENTER + "/password_and_security")
    token = _tokens(html)
    payload = _cp_gql(
        session, token, "FXAccountsCenterUnifiedContactPointRootQuery",
        {"interface": "FRL_WEB"}, _DOC_CP_ROOT,
    )
    node = (((payload.get("data", {}) or {}).get("fxcal_settings", {}) or {})
            .get("node", {}) or {})
    entry = next(
        (
            point
            for point in node.get("all_contact_points") or []
            if str(point.get("normalized_contact_point", "")).lower()
            == email.strip().lower()
        ),
        None,
    )
    if not entry:
        raise HardeningError("not_found", f"{email} is not a contact point here")
    payload = _cp_gql(
        session, token, "FXAccountsCenterUnifiedDeleteContactPointMutation",
        {
            "contact_point_id": entry["contact_point_id"],
            "contact_point_type": "EMAIL",
            "client_mutation_id": f"mutation_id_{int(time.time() * 1000)}",
            "family_device_id": "device_id_fetch_datr",
        },
        _DOC_CP_DELETE,
    )
    result = ((payload.get("data", {}) or {}).get("xfb_delete_feta_contact_point", {}) or {})
    if result.get("success") is not True:
        raise HardeningError(
            "remove_failed", f"deletion rejected: {result.get('error_text')!r}"
        )
    return entry.get("normalized_contact_point") or email


def _cp_address(session):
    """The account's login contact point, read from Accounts Center state."""
    html = _html(session, ACCOUNTS_CENTER + "/password_and_security")
    token = _tokens(html)
    payload = _cp_gql(
        session, token, "FXAccountsCenterUnifiedContactPointRootQuery",
        {"interface": "FRL_WEB"}, _DOC_CP_ROOT,
    )
    node = (((payload.get("data", {}) or {}).get("fxcal_settings", {}) or {})
            .get("node", {}) or {})
    points = node.get("all_contact_points") or []
    for point in points:
        if point.get("contact_point_type") == "EMAIL":
            return point.get("normalized_contact_point")
    raise HardeningError("no_contact_point", "account exposes no email contact point")
