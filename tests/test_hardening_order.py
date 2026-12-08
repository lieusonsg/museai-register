"""Ordering of the optional hardening steps inside a full task run.

Two properties locked here (both learned from live traffic 2026-12-05):

- The invite redemption runs *before* hardening: the last hardening step
  (password creation) invalidates the authenticated session that both the
  redeem and the contact-point mutations need.
- ``drop_registration_email`` only removes the registration address after a
  spare contact point was confirmed in the same run, so an account never
  ends up contact-less.
"""

import pytest

from app import hardening
from app.protocol import ProtocolClient
from app.service import TaskManager
from app.storage import Storage
from tests.fixtures import OtpSession, client_factory, wait_for
from tests.test_registration import account


@pytest.fixture
def make_manager(tmp_path):
    resources = []

    def create():
        store = Storage(tmp_path / str(len(resources)))
        manager = TaskManager(
            store, client_factory=client_factory("success"), otp_session_factory=OtpSession
        )
        resources.append((manager, store))
        return manager, store

    yield create
    for manager, store in resources:
        manager.close()
        store.close()


def full_account():
    return account(
        invite_code="FIXTURE",
        enable_2fa=True,
        spare_email="spare@example.test",
        mailbox_api="https://api.example.test",
        drop_registration_email=True,
        set_password=True,
    )


def test_redeem_precedes_hardening_and_registration_email_is_dropped(
    make_manager, monkeypatch
):
    order = []
    monkeypatch.setattr(
        ProtocolClient, "redeem_checked",
        lambda self, code: order.append("redeem") or ("redeemed", "FIXTURE-OWN"),
    )
    monkeypatch.setattr(
        hardening, "enable_totp",
        lambda session, emit=None: order.append("totp")
        or {"totp_key_id": 1, "totp_seed": "FIXTURESEED"},
    )
    monkeypatch.setattr(
        hardening, "add_spare_email",
        lambda session, email, fetch_otp, emit=None: order.append("add_spare")
        or email,
    )
    monkeypatch.setattr(
        hardening, "remove_contact_point",
        lambda session, email, emit=None: order.append("remove") or email,
    )
    monkeypatch.setattr(
        hardening, "set_password",
        lambda session, password, fetch_otp, seed, emit=None, email=None: order.append("password")
        or True,
    )

    manager, store = make_manager()
    created = manager.create([full_account()])[0]
    result = wait_for(manager, created["id"])

    assert result["status"] == "succeeded"
    assert result["invite_status"] == "redeemed"
    assert order == ["redeem", "totp", "add_spare", "remove", "password"]
    credentials = store.credentials(created["id"])  # hardening_meta is flattened
    assert credentials["spare_emails"] == ["spare@example.test"]
    assert credentials["released_emails"] == ["fixture@example.test"]
    assert credentials["totp_seed"] == "FIXTURESEED"
    assert credentials["password"].startswith("Mp") and credentials["password"].endswith("!7")


def test_registration_email_survives_when_no_spare_was_confirmed(
    make_manager, monkeypatch
):
    order = []

    def add_spare(session, email, fetch_otp, emit=None):
        order.append("add_spare")
        raise hardening.HardeningError("verify_failed", "fixture refusal")

    monkeypatch.setattr(
        hardening, "enable_totp",
        lambda session, emit=None: {"totp_key_id": 1, "totp_seed": "FIXTURESEED"},
    )
    monkeypatch.setattr(hardening, "add_spare_email", add_spare)
    monkeypatch.setattr(
        hardening, "remove_contact_point",
        lambda session, email, emit=None: order.append("remove") or email,
    )
    monkeypatch.setattr(
        hardening, "set_password",
        lambda session, password, fetch_otp, seed, emit=None, email=None: order.append("password")
        or True,
    )

    manager, store = make_manager()
    created = manager.create([full_account()])[0]
    result = wait_for(manager, created["id"])

    assert result["status"] == "succeeded"
    assert order == ["add_spare", "password"]  # removal gated off
    credentials = store.credentials(created["id"])
    assert "released_emails" not in credentials
    warnings = [str(item.get("message")) for item in result.get("events", [])]
    assert any("备用邮箱未确认" in message for message in warnings)
