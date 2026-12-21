"""Stateless Dual-Rail "Receipts-Included" Reverse Proxy (wm-pay-proxy).

Sits in front of any HTTP/MCP partner backend with a 10-line declarative JSON
config. On unauthenticated requests it returns HTTP 402 with strictly two rails:
  1. x402 v2 (Base Mainnet USDC, eip155:8453, Bazaar schema extension)
  2. Stripe MPP Tempo session voucher (WWW-Authenticate: Payment)

On paid calls it verifies payment, forwards to the configured upstream (with
SSRF protections and no redirects), and attaches a zero-retention, offline-
verifiable continuity-receipt/0.5 Ed25519 delivery attestation in both
``X-WhiteMagic-Receipt`` and ``Payment-Receipt`` headers.
"""
from __future__ import annotations

import argparse
import base64
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import secrets
import sys
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request
import uuid

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:  # pragma: no cover
    CRYPTOGRAPHY_AVAILABLE = False

try:
    from eth_account import Account
    from eth_account.messages import encode_typed_data

    ETH_ACCOUNT_AVAILABLE = True
except ImportError:  # pragma: no cover
    ETH_ACCOUNT_AVAILABLE = False


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CONTINUITY_SPEC_ID = "continuity-receipt/0.5"
DEFAULT_NETWORK = "eip155:8453"
DEFAULT_BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
DEFAULT_RELAY_FEE_PCT = "0.005"  # 0.5%
DEFAULT_RELAY_FEE_FLAT_USD = "0.0005"
MAX_ALLOWED_TIMEOUT_SECONDS = 300
MAX_CHALLENGE_HEADER_BYTES = 8192
MAX_REQUEST_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB safety cap

CHAIN_IDS: dict[str, int] = {
    "eip155:8453": 8453,
    "eip155:84532": 84532,
    "eip155:1": 1,
    "eip155:42161": 42161,
    "eip155:137": 137,
}

EIP3009_TYPES = {
    "TransferWithAuthorization": [
        {"name": "from", "type": "address"},
        {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
    ]
}

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}
_MULTICODEC_ED25519 = b"\xed\x01"
_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)


# ---------------------------------------------------------------------------
# Encoding / Canonicalization / Ed25519 did:key (continuity-receipt compatible)
# ---------------------------------------------------------------------------


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def b58encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = _B58_ALPHABET[rem] + out
    pad = 0
    for byte in data:
        if byte == 0:
            pad += 1
        else:
            break
    return "1" * pad + out


def b58decode(text: str) -> bytes:
    num = 0
    for ch in text:
        if ch not in _B58_MAP:
            raise ValueError("invalid base58 character")
        num = num * 58 + _B58_MAP[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big")
    pad = 0
    for ch in text:
        if ch == "1":
            pad += 1
        else:
            break
    return b"\x00" * pad + raw


def _reject_floats(obj: Any) -> None:
    """Reject floats for continuity-receipt v0 canonical JSON compliance."""
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, float):
            raise ValueError("floats are not allowed in continuity receipts (v0)")
        if isinstance(cur, dict):
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise ValueError("canonical JSON object keys must be strings")
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JCS-subset bytes (sorted keys, no whitespace, no floats)."""
    _reject_floats(obj)
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode(
        "utf-8"
    )


def sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _uuid7() -> str:
    ms = int(time.time() * 1000)
    rand = os.urandom(10)
    raw = bytearray(16)
    raw[0:6] = ms.to_bytes(6, "big")
    raw[6] = 0x70 | (rand[0] & 0x0F)
    raw[7] = rand[1]
    raw[8] = 0x80 | (rand[2] & 0x3F)
    raw[9:16] = rand[3:10]
    return "urn:uuid:" + str(uuid.UUID(bytes=bytes(raw)))


def _utc_now_rfc3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_ed25519_keypair(seed: bytes | None = None) -> tuple[str, Any]:
    """Return ``(did:key, Ed25519PrivateKey)``."""
    if not CRYPTOGRAPHY_AVAILABLE:
        raise RuntimeError("Ed25519 signing requires the 'cryptography' package")
    priv = (
        Ed25519PrivateKey.from_private_bytes(seed)
        if seed is not None
        else Ed25519PrivateKey.generate()
    )
    raw_pub = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return "did:key:z" + b58encode(_MULTICODEC_ED25519 + raw_pub), priv


def did_key_to_raw_pubkey(did: str) -> bytes:
    if not isinstance(did, str) or not did.startswith("did:key:z"):
        raise ValueError("unsupported did:key format")
    raw = b58decode(did[len("did:key:z") :])
    if not raw.startswith(_MULTICODEC_ED25519) or len(raw) != 34:
        raise ValueError("did:key is not an Ed25519 key")
    return raw[2:]


def verify_ed25519_did_key(did: str, message: bytes, sig_b64u: str) -> bool:
    if not CRYPTOGRAPHY_AVAILABLE:
        raise RuntimeError("Ed25519 verification requires the 'cryptography' package")
    try:
        raw_pub = did_key_to_raw_pubkey(did)
        sig = b64u_decode(sig_b64u)
        if len(sig) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(raw_pub).verify(sig, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def unsigned_receipt_view(receipt: dict[str, Any]) -> dict[str, Any]:
    view = dict(receipt)
    view.pop("sig", None)
    return view


def receipt_digest(receipt: dict[str, Any]) -> str:
    return sha256_prefixed(canonical_json_bytes(unsigned_receipt_view(receipt)))


# ---------------------------------------------------------------------------
# Monetary helpers (exact integer micro-USD / USDC 6-decimal atomic units)
# ---------------------------------------------------------------------------


def usd_to_micro_usd(value: str | int | Decimal) -> int:
    """Parse USD price string (e.g. '0.005') into exact integer micro-USD (1e-6)."""
    if isinstance(value, bool):
        raise ValueError("boolean is not a valid USD price")
    dec = Decimal(str(value))
    if dec <= 0:
        raise ValueError("USD price must be positive")
    micro = (dec * Decimal("1000000")).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    result = int(micro)
    if result <= 0:
        raise ValueError("USD price rounds to zero micro-USD")
    return result


def micro_usd_to_str(micro_usd: int) -> str:
    return f"{Decimal(micro_usd) / Decimal('1000000'):.6f}"


def compute_relay_fee_micro_usd(
    price_micro_usd: int,
    relay_fee_pct: str | Decimal = DEFAULT_RELAY_FEE_PCT,
    relay_fee_flat_usd: str | Decimal = DEFAULT_RELAY_FEE_FLAT_USD,
) -> int:
    """Return transparent relay fee in micro-USD (max of percentage or flat floor)."""
    pct = Decimal(str(relay_fee_pct))
    flat_dec = Decimal(str(relay_fee_flat_usd))
    if pct < 0 or flat_dec < 0:
        raise ValueError("relay fee parameters must be non-negative")
    pct_micro = int(
        (Decimal(price_micro_usd) * pct).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    )
    flat_micro = int(
        (flat_dec * Decimal("1000000")).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    )
    return max(pct_micro, flat_micro)


# ---------------------------------------------------------------------------
# SSRF protection
# ---------------------------------------------------------------------------


def validate_upstream_url(url: str, *, allow_loopback: bool = False) -> str:
    """Validate configured upstream URL against SSRF / metadata IP targets."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("upstream_url must use http or https")
    if parsed.username or parsed.password or parsed.fragment or not parsed.hostname:
        raise ValueError("upstream_url must include host and no credentials/fragment")
    host = parsed.hostname.lower()
    if host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"upstream host {host!r} is blocked (metadata endpoint)")

    is_ip = False
    try:
        ip = ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        ip = None

    if is_ip and ip is not None:
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise ValueError(f"upstream IP {ip} is blocked (link-local/unspecified)")
        if ip.is_loopback:
            if not allow_loopback:
                raise ValueError("loopback upstream requires allow_loopback_upstream=true")
        elif ip.is_private and not allow_loopback:
            raise ValueError("private RFC1918 upstream requires allow_loopback_upstream=true")
    elif host in ("localhost",):
        if not allow_loopback:
            raise ValueError("localhost upstream requires allow_loopback_upstream=true")

    if parsed.scheme == "http" and not (
        allow_loopback and (host == "localhost" or (ip is not None and ip.is_loopback))
    ):
        raise ValueError("upstream_url must use https (except loopback in test mode)")

    # Touch port to fail fast on malformed port numbers.
    _ = parsed.port
    return url.rstrip("/")


# ---------------------------------------------------------------------------
# Declarative Config
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProxyConfig:
    """Declarative 10-line configuration for a partner API behind wm-pay-proxy."""

    upstream_url: str
    price_usd: str
    recipient_address: str
    stripe_account: str
    bazaar_schema: dict[str, Any] = field(default_factory=dict)
    relay_fee_pct: str = DEFAULT_RELAY_FEE_PCT
    relay_fee_flat_usd: str = DEFAULT_RELAY_FEE_FLAT_USD
    mpp_session_price_usd: str | None = None
    max_timeout_seconds: int = MAX_ALLOWED_TIMEOUT_SECONDS
    network: str = DEFAULT_NETWORK
    asset: str = DEFAULT_BASE_USDC
    resource_label: str = "partner-api"
    allow_loopback_upstream: bool = False
    environment: str = "staging"

    def __post_init__(self) -> None:
        cleaned_url = validate_upstream_url(
            self.upstream_url, allow_loopback=self.allow_loopback_upstream
        )
        object.__setattr__(self, "upstream_url", cleaned_url)
        if not _EVM_ADDR_RE.fullmatch(self.recipient_address):
            raise ValueError("recipient_address must be a valid 0x EVM address")
        if not _EVM_ADDR_RE.fullmatch(self.asset):
            raise ValueError("asset must be a valid 0x EVM address")
        if self.network not in CHAIN_IDS:
            raise ValueError(f"unsupported network: {self.network}")
        if not isinstance(self.stripe_account, str) or not self.stripe_account.strip():
            raise ValueError("stripe_account is required")
        # Validate prices parse cleanly to positive micro-USD.
        usd_to_micro_usd(self.price_usd)
        if self.mpp_session_price_usd is not None:
            usd_to_micro_usd(self.mpp_session_price_usd)
        # Validate relay fee parameters.
        compute_relay_fee_micro_usd(
            usd_to_micro_usd(self.price_usd), self.relay_fee_pct, self.relay_fee_flat_usd
        )
        # Clamp max_timeout_seconds <= 300.
        raw_timeout = int(self.max_timeout_seconds)
        if raw_timeout <= 0:
            raw_timeout = MAX_ALLOWED_TIMEOUT_SECONDS
        object.__setattr__(
            self, "max_timeout_seconds", min(MAX_ALLOWED_TIMEOUT_SECONDS, raw_timeout)
        )

    @property
    def price_micro_usd(self) -> int:
        return usd_to_micro_usd(self.price_usd)

    @property
    def mpp_price_micro_usd(self) -> int:
        if self.mpp_session_price_usd is not None:
            return usd_to_micro_usd(self.mpp_session_price_usd)
        return max(1, self.price_micro_usd // 2)

    @property
    def relay_fee_micro_usd(self) -> int:
        return compute_relay_fee_micro_usd(
            self.price_micro_usd, self.relay_fee_pct, self.relay_fee_flat_usd
        )

    @property
    def mpp_relay_fee_micro_usd(self) -> int:
        return compute_relay_fee_micro_usd(
            self.mpp_price_micro_usd, self.relay_fee_pct, self.relay_fee_flat_usd
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProxyConfig":
        allowed = {
            "upstream_url",
            "price_usd",
            "recipient_address",
            "stripe_account",
            "bazaar_schema",
            "relay_fee_pct",
            "relay_fee_flat_usd",
            "mpp_session_price_usd",
            "max_timeout_seconds",
            "network",
            "asset",
            "resource_label",
            "allow_loopback_upstream",
            "environment",
        }
        filtered = {k: v for k, v in data.items() if k in allowed}
        return cls(**filtered)

    @classmethod
    def from_json_file(cls, path: str) -> "ProxyConfig":
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("proxy config JSON must be an object")
        return cls.from_dict(data)


# ---------------------------------------------------------------------------
# Replay-protected Nonce Store
# ---------------------------------------------------------------------------


class NonceStore:
    """Thread-safe bounded TTL nonce registry preventing payment replays."""

    def __init__(self, max_entries: int = 50_000, ttl_seconds: int = 600) -> None:
        self._max_entries = max_entries
        self._ttl_seconds = ttl_seconds
        self._entries: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def check_and_mark(self, namespace: str, nonce: str, now: float | None = None) -> bool:
        """Return True if nonce is fresh (and mark it used); False if replayed."""
        ts = time.time() if now is None else now
        key = f"{namespace}:{nonce}"
        with self._lock:
            # Evict expired entries from the front.
            cutoff = ts - self._ttl_seconds
            while self._entries:
                oldest_key, oldest_ts = next(iter(self._entries.items()))
                if oldest_ts < cutoff:
                    self._entries.popitem(last=False)
                else:
                    break
            if key in self._entries:
                return False
            self._entries[key] = ts
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            return True


# ---------------------------------------------------------------------------
# Dual-Rail HTTP 402 Challenge Builder (strictly 2 rails, < 8.1 KB headers)
# ---------------------------------------------------------------------------


def build_402_challenge(
    config: ProxyConfig,
    request_url: str,
    *,
    now: int | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Build dual-rail HTTP 402 JSON body and headers (< 8192 bytes total)."""
    ts = int(time.time()) if now is None else int(now)
    timeout = min(MAX_ALLOWED_TIMEOUT_SECONDS, int(config.max_timeout_seconds))
    description = str(config.bazaar_schema.get("description", config.resource_label))[:480]
    bazaar_meta = {
        "discoverable": True,
        "description": description,
    }
    if "input_schema" in config.bazaar_schema:
        bazaar_meta["inputSchema"] = config.bazaar_schema["input_schema"]
    if "output_schema" in config.bazaar_schema:
        bazaar_meta["outputSchema"] = config.bazaar_schema["output_schema"]

    x402_offer = {
        "scheme": "exact",
        "network": config.network,
        "amount": str(config.price_micro_usd),
        "asset": config.asset,
        "payTo": config.recipient_address,
        "maxTimeoutSeconds": timeout,
        "extra": {
            "name": "USD Coin",
            "version": "2",
            "relayFeeUsd": micro_usd_to_str(config.relay_fee_micro_usd),
        },
    }

    mpp_request = {
        "account": config.stripe_account,
        "amount": str(config.mpp_price_micro_usd),
        "currency": "usd_micro",
        "expiresAt": ts + timeout,
        "intent": "session",
        "method": "tempo",
        "relayFeeMicroUsd": config.mpp_relay_fee_micro_usd,
        "resource": request_url,
    }
    mpp_request_b64u = b64u_encode(canonical_json_bytes(mpp_request))
    www_auth = (
        f'Payment method="tempo", intent="session", '
        f'realm="{config.resource_label}", request="{mpp_request_b64u}"'
    )

    body = {
        "x402Version": 2,
        "resource": {"url": request_url, "description": description},
        "accepts": [x402_offer],
        "rails": [
            {
                "id": "x402-v2-base-usdc",
                "network": config.network,
                "amount": str(config.price_micro_usd),
                "priceUsd": micro_usd_to_str(config.price_micro_usd),
                "relayFeeUsd": micro_usd_to_str(config.relay_fee_micro_usd),
            },
            {
                "id": "stripe-mpp-tempo-session",
                "method": "tempo",
                "intent": "session",
                "account": config.stripe_account,
                "amount": str(config.mpp_price_micro_usd),
                "priceUsd": micro_usd_to_str(config.mpp_price_micro_usd),
                "relayFeeUsd": micro_usd_to_str(config.mpp_relay_fee_micro_usd),
            },
        ],
        "extensions": {
            "bazaar": bazaar_meta,
        },
    }

    payment_required_b64 = base64.b64encode(
        json.dumps(
            {
                "x402Version": 2,
                "resource": body["resource"],
                "accepts": body["accepts"],
                "extensions": {"bazaar": {"discoverable": True, "description": description}},
            },
            separators=(",", ":"),
        ).encode("utf-8")
    ).decode("ascii")

    headers = {
        "Content-Type": "application/json",
        "Payment-Required": payment_required_b64,
        "WWW-Authenticate": www_auth,
    }

    total_header_bytes = sum(len(k) + 2 + len(v) + 2 for k, v in headers.items())
    if total_header_bytes >= MAX_CHALLENGE_HEADER_BYTES:
        raise ValueError(
            f"402 challenge headers exceed {MAX_CHALLENGE_HEADER_BYTES}B budget "
            f"(got {total_header_bytes}B)"
        )
    return body, headers


# ---------------------------------------------------------------------------
# Payment Verification (Rail 1: x402 v2 Base USDC, Rail 2: Stripe MPP Tempo)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedPayment:
    rail: str
    payer_id: str
    amount_micro_usd: int
    relay_fee_micro_usd: int
    payment_ref_hash: str
    nonce: str


def verify_x402_payment(
    header_value: str,
    config: ProxyConfig,
    nonce_store: NonceStore,
    *,
    now: int | None = None,
    signature_verifier: Callable[[dict[str, Any], dict[str, Any], str], bool] | None = None,
) -> tuple[VerifiedPayment | None, str]:
    """Validate an x402 v2 ``PAYMENT-SIGNATURE`` header."""
    ts = int(time.time()) if now is None else int(now)
    try:
        raw = base64.b64decode(header_value.strip(), validate=True)
        payment = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None, "malformed_x402_header"

    if not isinstance(payment, dict):
        return None, "malformed_x402_payload"
    if payment.get("x402Version") not in (1, 2):
        return None, "unsupported_x402_version"

    accepted = payment.get("accepted")
    payload = payment.get("payload")
    if not isinstance(accepted, dict) or not isinstance(payload, dict):
        return None, "missing_x402_fields"

    if accepted.get("network") != config.network:
        return None, "wrong_network"
    if str(accepted.get("asset", "")).lower() != config.asset.lower():
        return None, "wrong_asset"
    if str(accepted.get("payTo", "")).lower() != config.recipient_address.lower():
        return None, "wrong_recipient"

    auth = payload.get("authorization")
    sig_hex = payload.get("signature")
    if not isinstance(auth, dict) or not isinstance(sig_hex, str) or not sig_hex:
        return None, "missing_x402_authorization"

    if str(auth.get("to", "")).lower() != config.recipient_address.lower():
        return None, "wrong_authorization_recipient"

    try:
        value = int(str(auth["value"]))
        valid_after = int(str(auth["validAfter"]))
        valid_before = int(str(auth["validBefore"]))
    except (KeyError, ValueError):
        return None, "malformed_authorization_amounts"

    if value < config.price_micro_usd:
        return None, "underpayment"
    if ts < valid_after or ts > valid_before:
        return None, "authorization_expired"

    payer = str(auth.get("from", ""))
    if not _EVM_ADDR_RE.fullmatch(payer):
        return None, "invalid_payer_address"

    nonce = str(auth.get("nonce", ""))
    if not nonce or len(nonce) < 10:
        return None, "invalid_nonce"

    # Signature verification BEFORE consuming nonce so invalid attempts don't pollute.
    if signature_verifier is not None:
        sig_ok = bool(signature_verifier(accepted, auth, sig_hex))
    elif ETH_ACCOUNT_AVAILABLE:
        try:
            extra = accepted.get("extra", {})
            domain = {
                "name": str(extra.get("name", "USD Coin")),
                "version": str(extra.get("version", "2")),
                "chainId": CHAIN_IDS[config.network],
                "verifyingContract": config.asset,
            }
            typed_auth = {
                "from": payer,
                "to": str(auth["to"]),
                "value": value,
                "validAfter": valid_after,
                "validBefore": valid_before,
                "nonce": nonce,
            }
            signable = encode_typed_data(
                full_message={
                    "types": EIP3009_TYPES,
                    "primaryType": "TransferWithAuthorization",
                    "domain": domain,
                    "message": typed_auth,
                }
            )
            recovered = Account.recover_message(signable, signature=sig_hex)
            sig_ok = recovered.lower() == payer.lower()
        except Exception:
            sig_ok = False
    else:
        return None, "no_x402_verifier_available"

    if not sig_ok:
        return None, "invalid_x402_signature"

    if not nonce_store.check_and_mark("x402", nonce, now=float(ts)):
        return None, "nonce_replay"

    return (
        VerifiedPayment(
            rail="x402-v2-base-usdc",
            payer_id=f"eip155:{CHAIN_IDS[config.network]}:{payer.lower()}",
            amount_micro_usd=value,
            relay_fee_micro_usd=config.relay_fee_micro_usd,
            payment_ref_hash=sha256_prefixed(canonical_json_bytes({"nonce": nonce, "rail": "x402"})),
            nonce=nonce,
        ),
        "ok",
    )


def verify_mpp_voucher(
    auth_header: str,
    config: ProxyConfig,
    nonce_store: NonceStore,
    request_body: bytes,
    *,
    now: int | None = None,
    hmac_secret: bytes | None = None,
    trusted_did_keys: set[str] | None = None,
) -> tuple[VerifiedPayment | None, str]:
    """Validate ``Authorization: Payment <b64url-json-voucher>`` (Stripe MPP Tempo session).

    Supports either:
      - Ed25519 signature (`alg: "ed25519"`, `key: "did:key:z..."`, `value: b64u`)
      - Test-mode HMAC-SHA256 (`alg: "hs256"`, `value: b64u`) when `hmac_secret` is configured
    Enforces account match, minimum price, expiry, body SHA-256 binding, and unique nonce.
    """
    ts = int(time.time()) if now is None else int(now)
    stripped = auth_header.strip()
    if not stripped.lower().startswith("payment "):
        return None, "unsupported_auth_scheme"
    token = stripped[8:].strip()
    if not token:
        return None, "empty_mpp_token"

    try:
        voucher = json.loads(b64u_decode(token).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None, "malformed_mpp_voucher"

    if not isinstance(voucher, dict):
        return None, "malformed_mpp_voucher"

    sig = voucher.get("sig")
    if not isinstance(sig, dict):
        return None, "missing_mpp_signature"

    unsigned = {k: v for k, v in voucher.items() if k != "sig"}
    try:
        unsigned_bytes = canonical_json_bytes(unsigned)
    except ValueError:
        return None, "non_canonical_mpp_voucher"

    alg = sig.get("alg")
    sig_val = sig.get("value")
    if not isinstance(sig_val, str) or not sig_val:
        return None, "missing_mpp_signature_value"

    if alg == "ed25519":
        key_did = sig.get("key")
        if not isinstance(key_did, str):
            return None, "missing_mpp_did_key"
        if trusted_did_keys is not None and key_did not in trusted_did_keys:
            return None, "untrusted_mpp_signer"
        if not verify_ed25519_did_key(key_did, unsigned_bytes, sig_val):
            return None, "invalid_mpp_signature"
        payer_id = key_did
    elif alg == "hs256":
        if not hmac_secret:
            return None, "hs256_not_enabled"
        expected = b64u_encode(hmac.new(hmac_secret, unsigned_bytes, hashlib.sha256).digest())
        if not hmac.compare_digest(expected, sig_val):
            return None, "invalid_mpp_signature"
        payer_id = str(unsigned.get("payer", "stripe:session"))
    else:
        return None, "unsupported_mpp_alg"

    if unsigned.get("account") != config.stripe_account:
        return None, "wrong_stripe_account"

    try:
        amount = int(unsigned["amount_micro_usd"])
        expires_at = int(unsigned["expires_at"])
    except (KeyError, ValueError, TypeError):
        return None, "malformed_mpp_terms"

    if amount < config.mpp_price_micro_usd:
        return None, "underpayment"
    if ts > expires_at:
        return None, "mpp_voucher_expired"

    expected_body_hash = sha256_prefixed(request_body)
    if unsigned.get("request_sha256") != expected_body_hash:
        return None, "request_body_hash_mismatch"

    nonce = str(unsigned.get("nonce", ""))
    if not nonce or len(nonce) < 6:
        return None, "invalid_nonce"

    if not nonce_store.check_and_mark("mpp", f"{payer_id}:{nonce}", now=float(ts)):
        return None, "nonce_replay"

    return (
        VerifiedPayment(
            rail="stripe-mpp-tempo-session",
            payer_id=payer_id,
            amount_micro_usd=amount,
            relay_fee_micro_usd=config.mpp_relay_fee_micro_usd,
            payment_ref_hash=sha256_prefixed(canonical_json_bytes({"nonce": nonce, "rail": "mpp"})),
            nonce=nonce,
        ),
        "ok",
    )


# ---------------------------------------------------------------------------
# Delivery Receipt Issuer & Standalone Offline Verifier (continuity-receipt/0.5)
# ---------------------------------------------------------------------------


def issue_delivery_receipt(
    *,
    issuer_did: str,
    issuer_private_key: Any,
    request_bytes: bytes,
    response_bytes: bytes,
    payment: VerifiedPayment,
    upstream_status: int,
    issued_at: str | None = None,
    task_id: str | None = None,
) -> dict[str, Any]:
    """Create a signed, zero-retention continuity-receipt/0.5 delivery.attestation."""
    if not CRYPTOGRAPHY_AVAILABLE:
        raise RuntimeError("Ed25519 signing requires the 'cryptography' package")
    body = {
        "request_hash": sha256_prefixed(request_bytes),
        "response_hash": sha256_prefixed(response_bytes),
        "counterparty": {"id": payment.payer_id},
        "rail": payment.rail,
        "amount_micro_usd": int(payment.amount_micro_usd),
        "price_usd": micro_usd_to_str(payment.amount_micro_usd),
        "relay_fee_micro_usd": int(payment.relay_fee_micro_usd),
        "relay_fee_usd": micro_usd_to_str(payment.relay_fee_micro_usd),
        "payment_ref_hash": payment.payment_ref_hash,
        "upstream_status": int(upstream_status),
    }
    envelope: dict[str, Any] = {
        "spec": CONTINUITY_SPEC_ID,
        "receipt_id": _uuid7(),
        "task_id": task_id or _uuid7(),
        "issued_at": issued_at or _utc_now_rfc3339(),
        "issuer": {"kind": "gateway", "id": issuer_did},
        "type": "delivery.attestation",
        "seq": 0,
        "prev": None,
        "body": body,
    }
    msg = canonical_json_bytes(envelope)
    sig_bytes = issuer_private_key.sign(msg)
    envelope["sig"] = {
        "alg": "ed25519",
        "key": issuer_did,
        "value": b64u_encode(sig_bytes),
    }
    return envelope


def encode_receipt_header(receipt: dict[str, Any]) -> str:
    return b64u_encode(canonical_json_bytes(receipt))


def decode_receipt_header(header_value: str) -> dict[str, Any]:
    data = json.loads(b64u_decode(header_value.strip()).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("receipt header must decode to a JSON object")
    return data


def verify_delivery_receipt(
    receipt_or_header: dict[str, Any] | str,
    *,
    expected_request_bytes: bytes | None = None,
    expected_response_bytes: bytes | None = None,
    expected_issuer_did: str | None = None,
) -> tuple[bool, str]:
    """100% offline verification of a continuity-receipt/0.5 delivery attestation."""
    if isinstance(receipt_or_header, str):
        try:
            receipt = decode_receipt_header(receipt_or_header)
        except (ValueError, UnicodeDecodeError):
            return False, "malformed_receipt_encoding"
    elif isinstance(receipt_or_header, dict):
        receipt = receipt_or_header
    else:
        return False, "invalid_receipt_type"

    if receipt.get("spec") != CONTINUITY_SPEC_ID:
        return False, "unsupported_spec"
    if receipt.get("type") != "delivery.attestation":
        return False, "unexpected_receipt_type"

    issuer = receipt.get("issuer")
    sig = receipt.get("sig")
    body = receipt.get("body")
    if not isinstance(issuer, dict) or not isinstance(sig, dict) or not isinstance(body, dict):
        return False, "missing_envelope_sections"

    issuer_did = issuer.get("id")
    if not isinstance(issuer_did, str) or not issuer_did.startswith("did:key:z"):
        return False, "invalid_issuer_did"
    if expected_issuer_did is not None and issuer_did != expected_issuer_did:
        return False, "issuer_did_mismatch"
    if sig.get("alg") != "ed25519" or sig.get("key") != issuer_did:
        return False, "signature_key_mismatch"

    sig_value = sig.get("value")
    if not isinstance(sig_value, str) or not sig_value:
        return False, "missing_signature_value"

    req_hash = body.get("request_hash")
    resp_hash = body.get("response_hash")
    if not (isinstance(req_hash, str) and _SHA256_PREFIXED_RE.fullmatch(req_hash)):
        return False, "invalid_request_hash"
    if not (isinstance(resp_hash, str) and _SHA256_PREFIXED_RE.fullmatch(resp_hash)):
        return False, "invalid_response_hash"
    if "counterparty" not in body or not isinstance(body["counterparty"], dict):
        return False, "missing_counterparty"

    try:
        unsigned_bytes = canonical_json_bytes(unsigned_receipt_view(receipt))
    except ValueError:
        return False, "non_canonical_receipt"

    if not verify_ed25519_did_key(issuer_did, unsigned_bytes, sig_value):
        return False, "invalid_signature"

    if expected_request_bytes is not None:
        if req_hash != sha256_prefixed(expected_request_bytes):
            return False, "request_hash_mismatch"
    if expected_response_bytes is not None:
        if resp_hash != sha256_prefixed(expected_response_bytes):
            return False, "response_hash_mismatch"

    return True, "ok"


# ---------------------------------------------------------------------------
# Upstream Forwarder & HTTP Server
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _forward_upstream(
    config: ProxyConfig,
    method: str,
    path: str,
    body: bytes,
    headers: dict[str, str],
    timeout: float = 30.0,
) -> tuple[int, bytes, str]:
    target = config.upstream_url + (path if path.startswith("/") else "/" + path)
    # Re-validate target host matches configured upstream (defense in depth).
    cfg_parsed = urllib.parse.urlsplit(config.upstream_url)
    tgt_parsed = urllib.parse.urlsplit(target)
    if (
        tgt_parsed.scheme != cfg_parsed.scheme
        or tgt_parsed.hostname != cfg_parsed.hostname
        or tgt_parsed.port != cfg_parsed.port
    ):
        raise ValueError("upstream redirect/host mismatch blocked")

    fwd_headers = {}
    for k, v in headers.items():
        kl = k.lower()
        if kl in (
            "content-type",
            "accept",
            "x-request-id",
        ):
            fwd_headers[k] = v

    req = urllib.request.Request(
        target,
        data=body if method in ("POST", "PUT", "PATCH") else None,
        headers=fwd_headers,
        method=method,
    )
    handlers: list[Any] = [_NoRedirect()]
    if config.allow_loopback_upstream:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        raw = resp.read()
        ctype = resp.headers.get("Content-Type", "application/json")
        return resp.status, raw, ctype


class ProxyState:
    """Shared stateless config + signing key + replay window for proxy handler."""

    def __init__(
        self,
        config: ProxyConfig,
        issuer_did: str | None = None,
        issuer_private_key: Any = None,
        *,
        nonce_store: NonceStore | None = None,
        mpp_hmac_secret: bytes | None = None,
        trusted_mpp_did_keys: set[str] | None = None,
        x402_signature_verifier: Callable[[dict[str, Any], dict[str, Any], str], bool] | None = None,
        upstream_timeout: float = 30.0,
    ) -> None:
        self.config = config
        if issuer_did is None or issuer_private_key is None:
            issuer_did, issuer_private_key = generate_ed25519_keypair()
        self.issuer_did = issuer_did
        self.issuer_private_key = issuer_private_key
        self.nonce_store = nonce_store or NonceStore()
        self.mpp_hmac_secret = mpp_hmac_secret
        self.trusted_mpp_did_keys = trusted_mpp_did_keys
        self.x402_signature_verifier = x402_signature_verifier
        self.upstream_timeout = upstream_timeout


def make_proxy_handler(state: ProxyState) -> type[BaseHTTPRequestHandler]:
    class DualRailProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep stdout/stderr quiet and zero-payload.

        def _send_json(
            self, status: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None
        ) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    if k.lower() in ("content-type", "content-length"):
                        continue
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _handle(self) -> None:
            if self.path == "/healthz" and self.command == "GET":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "proxy": "wm-pay-proxy",
                        "issuer_did": state.issuer_did,
                        "environment": state.config.environment,
                    },
                )
                return

            content_length = int(self.headers.get("Content-Length", "0") or "0")
            if content_length > MAX_REQUEST_BODY_BYTES:
                self._send_json(413, {"error": "request_body_too_large"})
                return
            req_body = self.rfile.read(content_length) if content_length > 0 else b""

            host = self.headers.get("Host", "localhost")
            scheme = "https" if self.headers.get("X-Forwarded-Proto") == "https" else "http"
            request_url = f"{scheme}://{host}{self.path}"

            payment_sig = self.headers.get("Payment-Signature")
            auth_header = self.headers.get("Authorization")

            verified: VerifiedPayment | None = None
            reason = "payment_required"

            if payment_sig:
                verified, reason = verify_x402_payment(
                    payment_sig,
                    state.config,
                    state.nonce_store,
                    signature_verifier=state.x402_signature_verifier,
                )
            elif auth_header and auth_header.strip().lower().startswith("payment "):
                verified, reason = verify_mpp_voucher(
                    auth_header,
                    state.config,
                    state.nonce_store,
                    req_body,
                    hmac_secret=state.mpp_hmac_secret,
                    trusted_did_keys=state.trusted_mpp_did_keys,
                )

            if verified is None:
                challenge_body, challenge_headers = build_402_challenge(state.config, request_url)
                challenge_body["error"] = reason
                self._send_json(402, challenge_body, challenge_headers)
                return

            try:
                status, resp_body, resp_ctype = _forward_upstream(
                    state.config,
                    self.command,
                    self.path,
                    req_body,
                    dict(self.headers.items()),
                    timeout=state.upstream_timeout,
                )
            except Exception:
                self._send_json(502, {"error": "upstream_unreachable"})
                return

            receipt = issue_delivery_receipt(
                issuer_did=state.issuer_did,
                issuer_private_key=state.issuer_private_key,
                request_bytes=req_body,
                response_bytes=resp_body,
                payment=verified,
                upstream_status=status,
            )
            encoded_receipt = encode_receipt_header(receipt)

            self.send_response(status)
            self.send_header("Content-Type", resp_ctype)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("X-WhiteMagic-Receipt", encoded_receipt)
            self.send_header("Payment-Receipt", encoded_receipt)
            self.send_header("X-WhiteMagic-Relay-Fee-Usd", micro_usd_to_str(verified.relay_fee_micro_usd))
            self.end_headers()
            self.wfile.write(resp_body)

        def do_GET(self) -> None:  # noqa: N802
            self._handle()

        def do_POST(self) -> None:  # noqa: N802
            self._handle()

        def do_PUT(self) -> None:  # noqa: N802
            self._handle()

        def do_DELETE(self) -> None:  # noqa: N802
            self._handle()

    return DualRailProxyHandler


def create_server(host: str, port: int, state: ProxyState) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_proxy_handler(state))


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="wm-pay-proxy",
        description="Stateless Dual-Rail Receipts-Included Reverse Proxy",
    )
    sub = parser.add_subparsers(dest="command")

    serve_cmd = sub.add_parser("serve", help="Run the dual-rail reverse proxy")
    serve_cmd.add_argument("--config", required=True, help="Path to declarative JSON config")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=8088)
    serve_cmd.add_argument(
        "--mpp-hmac-env",
        default="WM_PROXY_MPP_HMAC_SECRET",
        help="Optional env var name containing test-mode MPP HMAC secret",
    )

    verify_cmd = sub.add_parser("verify-receipt", help="Verify a delivery receipt offline")
    verify_cmd.add_argument("--receipt", required=True, help="Base64url receipt header or JSON file")
    verify_cmd.add_argument("--request-file", help="Optional raw request body file to check hash")
    verify_cmd.add_argument("--response-file", help="Optional raw response body file to check hash")
    verify_cmd.add_argument("--issuer-did", help="Optional expected issuer did:key")

    args = parser.parse_args(argv)
    if args.command == "verify-receipt":
        raw_arg = args.receipt
        if os.path.isfile(raw_arg):
            with open(raw_arg, "r", encoding="utf-8") as fh:
                content = fh.read().strip()
            receipt_input: dict[str, Any] | str = (
                json.loads(content) if content.startswith("{") else content
            )
        else:
            receipt_input = raw_arg
        req_bytes = open(args.request_file, "rb").read() if args.request_file else None
        resp_bytes = open(args.response_file, "rb").read() if args.response_file else None
        ok, reason = verify_delivery_receipt(
            receipt_input,
            expected_request_bytes=req_bytes,
            expected_response_bytes=resp_bytes,
            expected_issuer_did=args.issuer_did,
        )
        print(json.dumps({"valid": ok, "reason": reason}))
        return 0 if ok else 1

    if args.command == "serve":
        cfg = ProxyConfig.from_json_file(args.config)
        hmac_val = os.environ.get(args.mpp_hmac_env)
        state = ProxyState(
            cfg,
            mpp_hmac_secret=hmac_val.encode("utf-8") if hmac_val else None,
        )
        server = create_server(args.host, args.port, state)
        print(
            json.dumps(
                {
                    "status": "listening",
                    "host": args.host,
                    "port": server.server_address[1],
                    "issuer_did": state.issuer_did,
                    "environment": cfg.environment,
                }
            ),
            flush=True,
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
