# OTP mail delivery — 201 is not "sent"

## The claim split

`POST /api/auth/native/send-otp → 201 {registration_state:"otp_sent"}` says
the server accepted the request. It says **nothing** about the mail being
delivered. We observed, same day, same stack, same proxy:

- temp-mail boxes: OTP always arrived (33 s … ~2 min);
- several real, freshly created mailboxes: OTP **never** arrived, across
  hours, across two different proxy providers, while registration itself
  kept working.

Unresolved which side dropped them (mailbox-side filtering or the
Meta→gmail path); resolved that it was **not** the client (see probe
below). Never let a tool draw the "client is fine" conclusion for you —
and never let it conclude "Meta is blocking" without the same probe.

## Sender filter — the substring trap

| Mail type | Sender |
|---|---|
| Registration OTP | `security@account.meta.com` |
| Login / verify contact point / password reset | `notification@email.meta.com` |

Filter with `address.endswith(".meta.com")`. Do **not** use
`"@meta.com" in address`: in `security@account.meta.com` the domain is
preceded by `account.`, so the substring `"@meta.com"` does not occur —
the filter silently matches nothing. (We chased a phantom "homoglyph"
theory for three debugging rounds before seeing it. It is plain string
matching.)

## Mailbox health

- **Rate-limited mailbox**: a mailbox hammered with OTP requests stops
  receiving them entirely (`otp_sent` still returned). One lab mailbox
  never recovered the same day. Budget: one OTP request per code you
  actually consume; use resend endpoints, not re-sends of the initial one,
  and only when the mailbox is known-good.
- **One fresh mailbox per account** for registration; a recycled mailbox
  is fine only after its contact point was released.
- **Disposable domains** (`<tempmail-domain>`, temp-mail services): fine
  as *spare* contact points, **refused at registration completion**
  (`registrationBlocked`) — do not register accounts on them.

## Temp-mail reader contract (no-auth JSON API)

Shapes: `GET {base}/emails/{address}` → `{"success": true, "result":
[summary…]}` with `from_address` / `received_at`; `GET {base}/inbox/{id}`
→ detail with `text_content` / `html_content`. Requirements learned the
hard way:

- send a browser `User-Agent` — a plain urllib default gets HTTP 403;
- watermark with `after_unix` (start-of-step time minus a safety minute)
  so you never consume a stale code;
- extract the first N-digit run (`(?<!\d)(\d{N})(?!\d)`) from text, then
  html — registration/reset codes are 6- and 8-digit respectively;
- retention is on the order of hours: read codes when they arrive, do not
  plan to audit the box tomorrow;
- poll with a deadline and treat API hiccups as transient (keep polling
  until the deadline, then fail loudly).

## The delivery probe (isolate the fault in one run)

When OTP "does not arrive", run send-otp from the exact suspect stack
(same client class, same fingerprint, same proxy endpoint) to a **fresh
temp-mail address** and watch its API:

- code arrives → the stack and the exit IP deliver mail fine; the fault is
  mailbox-side or Meta→mailbox — switch mailbox, not code;
- no code → the stack/IP is being blackholed; fix the client or rotate the
  exit before touching any mailbox.

This one probe would have saved an afternoon of blaming fingerprints. Keep
it as a standing script in any new tool (`artifacts/probe_mail.py` in a
clone is a fine name for it).
