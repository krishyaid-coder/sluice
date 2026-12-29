"""ADAP receipt handling for Sluice.

An ADAP receipt is an authorization record minted by an authority gate.
It travels with the MCP request as two sibling fields on the JSON-RPC
envelope, ``_adap`` (a ten-field extract) and ``_adap_receipt`` (the signed
canonical body). Sluice treats the receipt as an authorization record, not
an execution record. The tool-call result is written to the audit trail
after the egress gate runs.
"""

from sluice.adap.context import AdapContext, parse_adap_context
from sluice.adap.ingress import AdapBinding, resolve_adap_ingress
from sluice.adap.verifier import (
    load_public_key,
    public_key_fingerprint,
    verify_receipt,
)

__all__ = [
    "AdapBinding",
    "AdapContext",
    "load_public_key",
    "parse_adap_context",
    "public_key_fingerprint",
    "resolve_adap_ingress",
    "verify_receipt",
]
