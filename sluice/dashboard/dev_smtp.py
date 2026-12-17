"""Tiny local SMTP catcher for testing the sign-in flow without a real relay.

Run it in one terminal:

    python -m sluice.dashboard.dev_smtp --port 1025 --inbox ./dev-inbox

Then in another, start Sluice with env pointing at it:

    SLUICE_SMTP_HOST=127.0.0.1 SLUICE_SMTP_PORT=1025 SLUICE_SMTP_STARTTLS=0 \\
    SLUICE_SMTP_FROM=dev@sluice.local python -m sluice ...

Every message that arrives is printed to this terminal and written to the
inbox dir as an .eml file. Nothing leaves the machine.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from email import message_from_bytes
from pathlib import Path


class _PrintHandler:
    def __init__(self, inbox: Path):
        self.inbox = inbox
        self.inbox.mkdir(parents=True, exist_ok=True)

    async def handle_DATA(self, server, session, envelope):  # noqa: N802 (aiosmtpd API)
        msg = message_from_bytes(envelope.content)
        rcpts = ", ".join(envelope.rcpt_tos)
        fname = self.inbox / f"{int(time.time() * 1000)}-{rcpts.split('@')[0]}.eml"
        fname.write_bytes(envelope.content)

        bar = "─" * 60
        print(bar)
        print(f"MAIL from   : {envelope.mail_from}")
        print(f"       rcpt : {rcpts}")
        print(f"       saved: {fname}")
        print(f"       subj : {msg.get('Subject', '')}")
        print(bar)
        body = None
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    body = part.get_payload(decode=True)
                    break
        else:
            body = msg.get_payload(decode=True)
        if body:
            print(body.decode("utf-8", errors="replace").rstrip())
            print(bar)
        sys.stdout.flush()
        return "250 OK"


def main() -> None:
    try:
        from aiosmtpd.controller import Controller
    except ImportError:
        sys.stderr.write(
            "aiosmtpd is not installed. Add it with `pip install aiosmtpd` "
            "or `pip install sluice-taint[dev]` and try again.\n"
        )
        sys.exit(2)

    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=1025)
    ap.add_argument("--inbox", type=Path, default=Path("./dev-inbox"))
    args = ap.parse_args()

    handler = _PrintHandler(args.inbox)
    controller = Controller(handler, hostname=args.host, port=args.port)
    controller.start()
    print(
        f"Sluice dev SMTP catcher on {args.host}:{args.port}, "
        f"inbox at {args.inbox.resolve()}"
    )
    print("Ctrl+C to stop.")
    try:
        asyncio.get_event_loop().run_forever()
    except KeyboardInterrupt:
        pass
    finally:
        controller.stop()


if __name__ == "__main__":
    main()
