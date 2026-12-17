from __future__ import annotations

import json
from pathlib import Path

import typer

from sluice.config.loader import find_config, load_config
from sluice.passkit.issuer import PassIssuer
from sluice.proxy.pipeline import Pipeline

pass_app = typer.Typer(help="Minted call-pass: public key and verify.")


def _issuer(config: Path | None) -> PassIssuer:
    path = find_config(str(config) if config else None)
    cfg = load_config(path)
    pipeline = Pipeline(cfg, audit=None)
    return pipeline.pass_issuer


@pass_app.command("jwks")
def jwks_cmd(
    config: Path | None = typer.Option(None, "--config"),
) -> None:
    """Print the Ed25519 public key as JWKS."""
    issuer = _issuer(config)
    if not issuer.enabled:
        typer.echo("call pass is off (set pass.enabled: true)", err=True)
        raise typer.Exit(1)
    typer.echo(json.dumps(issuer.jwks(), indent=2))


@pass_app.command("verify")
def verify_cmd(
    token: str = typer.Argument(..., help="Compact pass token"),
    once: bool = typer.Option(False, "--once", help="Reject if this jti was already seen"),
    aud: str | None = typer.Option(None, "--aud", help="Expected upstream name"),
    config: Path | None = typer.Option(None, "--config"),
) -> None:
    """Check a pass. Exit 0 if the signature, TTL, and optional replay check hold."""
    issuer = _issuer(config)
    if not issuer.enabled:
        typer.echo("call pass is off (set pass.enabled: true)", err=True)
        raise typer.Exit(1)
    try:
        claims = issuer.verify_token(token, once=once, audience=aud)
    except Exception as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    typer.echo(json.dumps(claims, indent=2, sort_keys=True))
