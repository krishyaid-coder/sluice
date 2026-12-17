from __future__ import annotations

import os
import smtplib
import ssl
import sys
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

import structlog

log = structlog.get_logger("sluice.dashboard.mail")


@dataclass
class MailerConfig:
    host: str = ""
    port: int = 587
    username: str = ""
    password: str = ""
    starttls: bool = True
    from_addr: str = "sluice@localhost"
    from_name: str = "Sluice"
    print_fallback: bool = True
    inbox_dir: str | None = None

    @classmethod
    def from_env(cls, override: MailerConfig | None = None) -> MailerConfig:
        base = override or cls()
        return cls(
            host=os.environ.get("SLUICE_SMTP_HOST", base.host),
            port=int(os.environ.get("SLUICE_SMTP_PORT", base.port)),
            username=os.environ.get("SLUICE_SMTP_USER", base.username),
            password=os.environ.get("SLUICE_SMTP_PASS", base.password),
            starttls=os.environ.get("SLUICE_SMTP_STARTTLS", "1") not in ("0", "false", "False"),
            from_addr=os.environ.get("SLUICE_SMTP_FROM", base.from_addr),
            from_name=os.environ.get("SLUICE_SMTP_FROM_NAME", base.from_name),
            print_fallback=base.print_fallback,
            inbox_dir=os.environ.get("SLUICE_INBOX_DIR", base.inbox_dir),
        )


class Mailer:
    """Three-mode mailer.

    1. Real SMTP when host is set. starttls on port 587, implicit TLS on 465.
    2. Local .eml inbox when inbox_dir is set (dev loopback).
    3. Stdout fallback when neither — prints a boxed OTP so docker logs show it.
    """

    def __init__(self, cfg: MailerConfig):
        self.cfg = cfg

    def send_signin_code(self, to: str, code: str, ttl_minutes: int) -> str:
        subject = "Your Sluice sign-in code"
        text = _text_body(code, ttl_minutes)
        html = _html_body(code, ttl_minutes)
        return self.send(to=to, subject=subject, text=text, html=html, kind="signin_code")

    def send(self, to: str, subject: str, text: str, html: str, kind: str = "generic") -> str:
        msg = EmailMessage()
        msg["From"] = f"{self.cfg.from_name} <{self.cfg.from_addr}>"
        msg["To"] = to
        msg["Subject"] = subject
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain="sluice.local")
        msg.set_content(text)
        msg.add_alternative(html, subtype="html")

        delivered = []
        if self.cfg.host:
            try:
                self._smtp_send(msg)
                delivered.append("smtp")
            except Exception as exc:
                log.warning("smtp_send_failed", err=str(exc), to=to, kind=kind)

        if self.cfg.inbox_dir:
            try:
                path = self._write_eml(msg)
                delivered.append(f"inbox:{path}")
            except Exception as exc:
                log.warning("inbox_write_failed", err=str(exc))

        if not delivered and self.cfg.print_fallback:
            self._print_fallback(msg, to=to, subject=subject, text=text)
            delivered.append("stdout")

        log.info("mail_sent", to=to, kind=kind, via=",".join(delivered) or "none")
        return ",".join(delivered) or "none"

    def _smtp_send(self, msg: EmailMessage) -> None:
        if self.cfg.port == 465:
            ctx = ssl.create_default_context()
            with smtplib.SMTP_SSL(self.cfg.host, self.cfg.port, context=ctx, timeout=15) as s:
                if self.cfg.username:
                    s.login(self.cfg.username, self.cfg.password)
                s.send_message(msg)
            return

        with smtplib.SMTP(self.cfg.host, self.cfg.port, timeout=15) as s:
            s.ehlo()
            if self.cfg.starttls and s.has_extn("starttls"):
                s.starttls(context=ssl.create_default_context())
                s.ehlo()
            if self.cfg.username:
                s.login(self.cfg.username, self.cfg.password)
            s.send_message(msg)

    def _write_eml(self, msg: EmailMessage) -> str:
        assert self.cfg.inbox_dir
        inbox = Path(self.cfg.inbox_dir).expanduser()
        inbox.mkdir(parents=True, exist_ok=True)
        import time as _t
        fname = f"{int(_t.time() * 1000)}-{msg['To'].split('@')[0]}.eml"
        path = inbox / fname
        path.write_bytes(msg.as_bytes())
        return str(path)

    def _print_fallback(self, msg: EmailMessage, to: str, subject: str, text: str) -> None:
        bar = "=" * 60
        out = sys.stdout
        out.write("\n")
        out.write(bar + "\n")
        out.write("  SLUICE SIGN-IN  (SMTP not configured, printed instead)\n")
        out.write(bar + "\n")
        out.write(f"  To:      {to}\n")
        out.write(f"  Subject: {subject}\n")
        out.write(f"\n{text.strip()}\n")
        out.write(bar + "\n\n")
        out.flush()

    def is_real(self) -> bool:
        return bool(self.cfg.host)


def _text_body(code: str, ttl_minutes: int) -> str:
    return (
        f"Your Sluice sign-in code is {code}.\n\n"
        f"It expires in {ttl_minutes} minutes and can only be used once.\n"
        "If you did not try to sign in, you can ignore this message.\n"
    )


def _html_body(code: str, ttl_minutes: int) -> str:
    return f"""\
<!doctype html>
<html>
<body style="margin:0;padding:0;background:#F3F1E8;font-family:-apple-system,
BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0F1A14;">
  <div style="max-width:520px;margin:48px auto;padding:40px 36px;
background:#FAFAF2;border:1px solid #CFCDC0;">
    <div style="font-family:ui-monospace,'JetBrains Mono',Menlo,monospace;
font-weight:700;letter-spacing:0.02em;font-size:18px;margin-bottom:28px;">
      <span style="display:inline-block;width:7px;height:7px;background:#16A34A;
border-radius:50%;margin-right:10px;vertical-align:middle;"></span>SLUICE
    </div>
    <div style="font-size:14px;color:#6A7268;letter-spacing:0.12em;
text-transform:uppercase;margin-bottom:10px;">Your sign-in code</div>
    <div style="font-family:ui-monospace,'JetBrains Mono',Menlo,monospace;
font-size:48px;letter-spacing:0.12em;color:#0F1A14;font-weight:400;
padding:16px 0;border-top:1px solid #CFCDC0;border-bottom:1px solid #CFCDC0;
margin-bottom:24px;">{code}</div>
    <p style="font-size:14px;line-height:1.6;color:#2E3A32;margin:0 0 12px;">
      Enter this code in the browser tab where you asked for it. It expires in
      {ttl_minutes} minutes and only works once.
    </p>
    <p style="font-size:13px;color:#6A7268;margin:0;">
      If you did not try to sign in, you can ignore this message.
    </p>
    <div style="margin-top:36px;padding-top:16px;border-top:1px solid #CFCDC0;
font-family:ui-monospace,'JetBrains Mono',Menlo,monospace;font-size:11px;
color:#9FA399;letter-spacing:0.1em;">
      SLUICE / LOCAL MCP GATE
    </div>
  </div>
</body>
</html>
"""
