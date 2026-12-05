"""Optional reader for a JSON mailbox API (tradacauoai-compatible).

The registration console stays mailbox-agnostic: OTP codes normally arrive
via ``otp_url`` polling or manual entry. This module lets the optional
post-registration steps (spare contact point, password creation) read OTP
mail directly from a no-auth JSON temp-mail service whose shapes are::

    GET {base}/emails/{address}  -> {"success": true, "result": [summary...]}
    GET {base}/inbox/{id}        -> {"success": true, "result": {message...}}

Message bodies carry ``text_content`` / ``html_content``. Only the minimum
is parsed: sender, unix receive time, and the first N-digit code in the
plain-text body.
"""

import json
import re
import time
import urllib.request

DEFAULT_BASE = "https://api.tradacauoai.click"
_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36"
)


class MailboxError(RuntimeError):
    """The mailbox API is unreachable or returns an unusable payload."""


class MailboxReader:
    def __init__(self, address, base=DEFAULT_BASE, timeout=15):
        if not address or "@" not in address:
            raise MailboxError("mailbox address is invalid")
        self.address = address.strip()
        self.base = base.rstrip("/")
        self.timeout = timeout

    def _get(self, path):
        request = urllib.request.Request(
            self.base + path, headers={"User-Agent": _USER_AGENT, "accept": "application/json"}
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            payload = json.load(response)
        if not isinstance(payload, dict) or not payload.get("success"):
            raise MailboxError(f"mailbox API rejected {path}")
        return payload.get("result")

    def messages(self, after_unix=0.0, sender_domain=".meta.com"):
        summaries = self._get(f"/emails/{self.address}")
        if not isinstance(summaries, list):
            raise MailboxError("mailbox API returned no message list")
        fresh = [
            item
            for item in summaries
            if isinstance(item, dict)
            and str(item.get("from_address", "")).endswith(sender_domain)
            # registration: security@account.meta.com
            # login/verify/reset: notification@email.meta.com
            and float(item.get("received_at") or 0) >= after_unix
        ]
        return sorted(fresh, key=lambda item: float(item.get("received_at") or 0))

    def latest_code(self, digits=6, after_unix=0.0, wait=120.0, poll=5.0):
        """Poll until a fresh Meta mail yields the first N-digit code."""
        deadline = time.monotonic() + wait
        pattern = re.compile(r"(?<!\d)(\d{%d})(?!\d)" % digits)
        while time.monotonic() < deadline:
            try:
                for summary in self.messages(after_unix=after_unix - 60):
                    detail = self._get(f"/inbox/{summary.get('id')}")
                    if not isinstance(detail, dict):
                        continue
                    body = (detail.get("text_content") or "") + "\n" + (
                        detail.get("html_content") or ""
                    )
                    found = pattern.search(body)
                    if found:
                        return found.group(1)
            except MailboxError:
                pass  # transient API hiccup; keep polling until the deadline
            time.sleep(poll)
        raise MailboxError(f"no {digits}-digit code arrived within {wait:.0f}s")
