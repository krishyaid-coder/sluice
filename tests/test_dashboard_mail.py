"""Tests for the SMTP sender's fallback paths.

Real SMTP is covered by a live docker-compose check, not here. These tests
exercise the inbox and stdout branches so the no-SMTP demo path cannot break.
"""
from __future__ import annotations

import io
import re
import sys
from pathlib import Path

from sluice.dashboard.mail import Mailer, MailerConfig


def test_sends_to_inbox_dir(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    mailer = Mailer(MailerConfig(host="", inbox_dir=str(inbox), print_fallback=False))
    result = mailer.send_signin_code(to="alice@example.com", code="123456", ttl_minutes=10)
    files = list(inbox.glob("*.eml"))
    assert len(files) == 1
    assert "inbox" in result
    body = files[0].read_text()
    assert "123456" in body
    assert "alice@example.com" in body
    assert re.search(r"Subject:.*123456", body) is None


def test_prints_to_stdout_when_nothing_else(monkeypatch) -> None:
    buf = io.StringIO()
    monkeypatch.setattr(sys, "stdout", buf)
    mailer = Mailer(MailerConfig(host="", inbox_dir=None, print_fallback=True))
    mailer.send_signin_code(to="alice@example.com", code="654321", ttl_minutes=5)
    out = buf.getvalue()
    assert "654321" in out
    assert "alice@example.com" in out
    assert "SLUICE" in out


def test_is_real_matches_host() -> None:
    assert Mailer(MailerConfig(host="")).is_real() is False
    assert Mailer(MailerConfig(host="smtp.example.com")).is_real() is True


def test_mailer_config_from_env(monkeypatch) -> None:
    monkeypatch.setenv("SLUICE_SMTP_HOST", "mail.example.com")
    monkeypatch.setenv("SLUICE_SMTP_PORT", "465")
    monkeypatch.setenv("SLUICE_SMTP_USER", "u")
    monkeypatch.setenv("SLUICE_SMTP_PASS", "p")
    monkeypatch.setenv("SLUICE_SMTP_FROM", "from@example.com")
    monkeypatch.setenv("SLUICE_SMTP_STARTTLS", "0")
    cfg = MailerConfig.from_env()
    assert cfg.host == "mail.example.com"
    assert cfg.port == 465
    assert cfg.username == "u"
    assert cfg.password == "p"
    assert cfg.from_addr == "from@example.com"
    assert cfg.starttls is False


def test_html_body_has_the_code() -> None:
    from sluice.dashboard.mail import _html_body

    html = _html_body("777888", 7)
    assert "777888" in html
    assert re.search(r"7\s*minutes", html)
