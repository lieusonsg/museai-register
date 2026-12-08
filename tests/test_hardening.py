import base64
import re

import pytest
from nacl.public import PrivateKey, SealedBox

from app import hardening
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def test_jazoest_uses_20000_plus_charsum():
    token = "AB:c9"
    assert hardening.jazoest(token) == str(sum(ord(c) for c in token) + 20000)


def test_totp_matches_rfc6238_vector():
    # RFC 6238 Appendix B seed (ASCII "12345678901234567890"), SHA-1.
    seed = base64.b32encode(b"12345678901234567890").decode()
    assert hardening.totp(seed, at=59) == "287082"
    assert hardening.totp(seed, at=1111111109) == "081804"


def test_totp_accepts_spaced_seed_text():
    seed = base64.b32encode(b"12345678901234567890").decode()
    spaced = " ".join(seed[i:i + 4] for i in range(0, len(seed), 4))
    assert hardening.totp(spaced, at=59) == "287082"


def test_generate_password_shape():
    password = hardening.generate_password()
    assert password.startswith("Mp") and password.endswith("!7")
    assert re.fullmatch(r"Mp[A-Za-z0-9]{20}!7", password)
    assert hardening.generate_password() != password


def test_pwd_browser_envelope_roundtrip():
    owner = PrivateKey.generate()
    pub_hex = bytes(owner.public_key).hex()
    blob = hardening.pwd_browser_envelope(pub_hex, 28, "s3cret-Pw!", "1796477100")
    prefix, version, ts, b64 = blob.split(":")
    assert (prefix, version, ts) == ("#PWD_BROWSER", "5", "1796477100")
    envelope = base64.b64decode(b64)
    assert envelope[0] == 1 and envelope[1] == 28
    sealed_len = int.from_bytes(envelope[2:4], "little")
    assert sealed_len == 80
    sealed = envelope[4:4 + sealed_len]
    tag = envelope[4 + sealed_len:4 + sealed_len + 16]
    ciphertext = envelope[4 + sealed_len + 16:]
    aes_key = SealedBox(owner).decrypt(sealed)
    plaintext = AESGCM(aes_key).decrypt(
        b"\x00" * 12, ciphertext + tag, b"1796477100"
    )
    assert plaintext == b"s3cret-Pw!"


def test_hardening_error_carries_step():
    error = hardening.HardeningError("add_failed", "boom")
    assert error.step == "add_failed"
    assert "boom" in str(error)


def test_enable_totp_requires_all_tokens():
    class FakeSession:
        def get(self, url, headers=None):
            class R:
                status_code = 200
                text = "<html>no tokens here</html>"
            return R()

    with pytest.raises(hardening.HardeningError) as caught:
        hardening.enable_totp(FakeSession())
    assert caught.value.step == "tokens_missing"


def test_account_id_is_optional_for_contact_point_pages():
    # Live 2026-12-05: the password_and_security root render carries
    # fb_dtsg/lsd/av/hsi but no profile_identifier; contact-point calls
    # must still work, only enable_totp requires the id.
    html = (
        '<html><script>["DTSGInitData",[],{"token":"dtsg1"},'
        '["LSD",[],{"token":"lsd1"},"NON_FACEBOOK_USER_ID":"42",'
        '"hsi":"hsi1"</script></html>'
    )
    token = hardening._tokens(html)
    assert token["fb_dtsg"] == "dtsg1" and token["lsd"] == "lsd1"
    assert token["av"] == "42" and token["hsi"] == "hsi1"
    assert token["account_id"] is None

    class FakeSession:
        def get(self, url, headers=None):
            class R:
                status_code = 200
                text = html
            return R()

    with pytest.raises(hardening.HardeningError) as caught:
        hardening.enable_totp(FakeSession())
    assert caught.value.step == "tokens_missing"
    assert "profile_identifier" in str(caught.value)


def test_recovery_contact_extraction():
    # 2026-12-08 live shape: eligible contact points arrive encrypted and
    # the nonce dispatch moved to a dedicated send-nonce call.
    new_shape = {"payload": {"account_cuid": "x", "initiate_view_data": {"all_cps": [
        {"encrypted_cp": "ENC1", "display_cp": "a@b.test",
         "cp_type": "EMAIL_ADDRESS", "is_user_entered_cp": True},
        {"encrypted_cp": "ENC2", "cp_type": "PHONE_NUMBER"},
    ]}}}
    assert hardening._recovery_contact(new_shape) == "ENC1"
    # legacy shape (and phone-only) -> None, plaintext path stays valid
    assert hardening._recovery_contact({"payload": {"account_cuid": "x"}}) is None
    assert hardening._recovery_contact({"payload": {"initiate_view_data": {
        "all_cps": [{"encrypted_cp": "E", "cp_type": "PHONE_NUMBER"}]}}}) is None
