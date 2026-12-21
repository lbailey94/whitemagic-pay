"""End-to-end and negative-control tests for wm-pay-proxy (dual-rail reverse proxy)."""
from __future__ import annotations

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

from eth_account import Account
from eth_account.messages import encode_typed_data

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PYTHON_SRC = os.path.join(REPO_ROOT, "python")
if PYTHON_SRC not in sys.path:
    sys.path.insert(0, PYTHON_SRC)

from whitemagic_pay.proxy import (  # noqa: E402
    CHAIN_IDS,
    DEFAULT_BASE_USDC,
    DEFAULT_NETWORK,
    EIP3009_TYPES,
    MAX_CHALLENGE_HEADER_BYTES,
    ProxyConfig,
    ProxyState,
    b64u_encode,
    build_402_challenge,
    canonical_json_bytes,
    compute_relay_fee_micro_usd,
    create_server,
    decode_receipt_header,
    generate_ed25519_keypair,
    main as proxy_cli_main,
    micro_usd_to_str,
    sha256_prefixed,
    verify_delivery_receipt,
)

CONTINUITY_REPO = "/home/lucas/Desktop/front burner/repos/continuity-receipt"


class _MockUpstreamHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        resp = json.dumps(
            {
                "ok": True,
                "path": self.path,
                "echo_secret_marker": "SENSITIVE_UPSTREAM_RESPONSE_PAYLOAD",
                "received_len": len(body),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


def _http_post(url: str, body: bytes, headers: dict[str, str] | None = None):
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        resp = opener.open(req, timeout=10)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        raw = resp.read()
        return resp.status, raw, {k.lower(): v for k, v in resp.headers.items()}


def _sign_x402_header(
    account,
    *,
    recipient: str,
    amount: int,
    nonce: str | None = None,
    valid_after: int | None = None,
    valid_before: int | None = None,
    network: str = DEFAULT_NETWORK,
    asset: str = DEFAULT_BASE_USDC,
    corrupt_sig: bool = False,
) -> str:
    now = int(time.time())
    auth = {
        "from": account.address,
        "to": recipient,
        "value": amount,
        "validAfter": now - 30 if valid_after is None else valid_after,
        "validBefore": now + 120 if valid_before is None else valid_before,
        "nonce": nonce or ("0x" + secrets.token_hex(32)),
    }
    domain = {
        "name": "USD Coin",
        "version": "2",
        "chainId": CHAIN_IDS[network],
        "verifyingContract": asset,
    }
    signable = encode_typed_data(
        full_message={
            "types": EIP3009_TYPES,
            "primaryType": "TransferWithAuthorization",
            "domain": domain,
            "message": auth,
        }
    )
    sig_hex = account.sign_message(signable).signature.hex()
    if not sig_hex.startswith("0x"):
        sig_hex = "0x" + sig_hex
    if corrupt_sig:
        flipped = "0" if sig_hex[-1] != "0" else "1"
        sig_hex = sig_hex[:-1] + flipped

    payment = {
        "x402Version": 2,
        "accepted": {
            "scheme": "exact",
            "network": network,
            "amount": str(amount),
            "asset": asset,
            "payTo": recipient,
            "extra": {"name": "USD Coin", "version": "2"},
        },
        "payload": {
            "signature": sig_hex,
            "authorization": {
                k: str(v) if k in ("value", "validAfter", "validBefore") else v
                for k, v in auth.items()
            },
        },
    }
    return base64.b64encode(json.dumps(payment, separators=(",", ":")).encode("utf-8")).decode(
        "ascii"
    )


def _sign_mpp_ed25519_header(
    did_key: str,
    priv_key,
    *,
    account: str,
    amount_micro_usd: int,
    request_body: bytes,
    nonce: str | None = None,
    expires_at: int | None = None,
    corrupt_sig: bool = False,
) -> str:
    unsigned = {
        "account": account,
        "amount_micro_usd": amount_micro_usd,
        "expires_at": int(time.time()) + 120 if expires_at is None else expires_at,
        "nonce": nonce or secrets.token_hex(12),
        "request_sha256": sha256_prefixed(request_body),
    }
    sig_bytes = bytearray(priv_key.sign(canonical_json_bytes(unsigned)))
    if corrupt_sig:
        sig_bytes[0] ^= 0xFF
    voucher = dict(unsigned)
    voucher["sig"] = {
        "alg": "ed25519",
        "key": did_key,
        "value": b64u_encode(bytes(sig_bytes)),
    }
    return "Payment " + b64u_encode(canonical_json_bytes(voucher))


def _sign_mpp_hs256_header(
    secret: bytes,
    *,
    account: str,
    amount_micro_usd: int,
    request_body: bytes,
    nonce: str | None = None,
    payer: str = "stripe:cus_test_123",
) -> str:
    unsigned = {
        "account": account,
        "amount_micro_usd": amount_micro_usd,
        "expires_at": int(time.time()) + 120,
        "nonce": nonce or secrets.token_hex(12),
        "payer": payer,
        "request_sha256": sha256_prefixed(request_body),
    }
    mac = hmac.new(secret, canonical_json_bytes(unsigned), hashlib.sha256).digest()
    voucher = dict(unsigned)
    voucher["sig"] = {"alg": "hs256", "value": b64u_encode(mac)}
    return "Payment " + b64u_encode(canonical_json_bytes(voucher))


class DualRailProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _MockUpstreamHandler)
        cls.upstream_port = cls.upstream.server_address[1]
        cls.upstream_thread = threading.Thread(target=cls.upstream.serve_forever, daemon=True)
        cls.upstream_thread.start()

        cls.recipient_acct = Account.create()
        cls.payer_acct = Account.create()
        cls.issuer_did, cls.issuer_priv = generate_ed25519_keypair(
            hashlib.sha256(b"wm-pay-proxy-test-issuer").digest()
        )
        cls.mpp_did, cls.mpp_priv = generate_ed25519_keypair(
            hashlib.sha256(b"wm-pay-proxy-test-mpp-client").digest()
        )
        cls.mpp_hmac_secret = b"test-only-hmac-secret-do-not-use-in-prod"

        cls.config = ProxyConfig(
            upstream_url=f"http://127.0.0.1:{cls.upstream_port}",
            price_usd="0.005",
            mpp_session_price_usd="0.0025",
            recipient_address=cls.recipient_acct.address,
            stripe_account="acct_TEST_PARTNER_01",
            bazaar_schema={
                "description": "Cryptographic receipt verification and partner API relay."
            },
            relay_fee_pct="0.005",
            relay_fee_flat_usd="0.0005",
            max_timeout_seconds=9999,  # Must clamp to 300.
            allow_loopback_upstream=True,
            environment="test",
        )
        cls.state = ProxyState(
            cls.config,
            issuer_did=cls.issuer_did,
            issuer_private_key=cls.issuer_priv,
            mpp_hmac_secret=cls.mpp_hmac_secret,
            trusted_mpp_did_keys={cls.mpp_did},
        )
        cls.proxy = create_server("127.0.0.1", 0, cls.state)
        cls.proxy_port = cls.proxy.server_address[1]
        cls.proxy_url = f"http://127.0.0.1:{cls.proxy_port}/v1/validate"
        cls.proxy_thread = threading.Thread(target=cls.proxy.serve_forever, daemon=True)
        cls.proxy_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.proxy.shutdown()
        cls.proxy.server_close()
        cls.upstream.shutdown()
        cls.upstream.server_close()

    def test_example_configs_load_and_respect_header_budget(self):
        for name in ("predge.proxy.json", "incentiv.proxy.json"):
            path = os.path.join(REPO_ROOT, "examples", name)
            cfg = ProxyConfig.from_json_file(path)
            self.assertEqual(cfg.environment, "example-staging-only")
            self.assertLessEqual(cfg.max_timeout_seconds, 300)
            body, headers = build_402_challenge(cfg, "https://proxy.example/v1/call")
            self.assertEqual(len(body["rails"]), 2)
            total = sum(len(k) + len(v) + 4 for k, v in headers.items())
            self.assertLess(total, MAX_CHALLENGE_HEADER_BYTES)

    def test_max_timeout_clamp_and_relay_fee_math(self):
        self.assertEqual(self.config.max_timeout_seconds, 300)
        # 0.5% of $0.005 is $0.000025; flat floor $0.0005 applies -> 500 micro-USD.
        self.assertEqual(compute_relay_fee_micro_usd(5000), 500)
        self.assertEqual(micro_usd_to_str(500), "0.000500")
        # 0.5% of $1.00 is $0.005 (5000 micro-USD) > $0.0005 flat floor.
        self.assertEqual(compute_relay_fee_micro_usd(1_000_000), 5000)

    def test_ssrf_blocks_metadata_loopback_and_insecure_hosts(self):
        for bad_url in (
            "http://169.254.169.254/latest/meta-data/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://example.com/api",
            "http://127.0.0.1:9000/api",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                ProxyConfig(
                    upstream_url=bad_url,
                    price_usd="0.005",
                    recipient_address=self.recipient_acct.address,
                    stripe_account="acct_TEST",
                    allow_loopback_upstream=False,
                )

    def test_402_dual_rail_challenge_and_budget(self):
        req_body = b'{"query":"SENSITIVE_REQUEST_PAYLOAD"}'
        status, raw, headers = _http_post(self.proxy_url, req_body)
        self.assertEqual(status, 402)
        payload = json.loads(raw.decode("utf-8"))
        self.assertEqual(payload["x402Version"], 2)
        self.assertEqual(len(payload["accepts"]), 1)
        self.assertEqual(payload["accepts"][0]["network"], "eip155:8453")
        self.assertEqual(payload["accepts"][0]["maxTimeoutSeconds"], 300)
        self.assertEqual(len(payload["rails"]), 2)
        self.assertIn("payment-required", headers)
        self.assertTrue(headers["www-authenticate"].startswith('Payment method="tempo"'))
        budget = sum(len(k) + len(v) + 4 for k, v in headers.items())
        self.assertLess(budget, MAX_CHALLENGE_HEADER_BYTES)

    def test_e2e_x402_v2_paid_call_and_offline_receipt(self):
        req_body = b'{"task":"verify","secret":"DO_NOT_RETAIN_REQ"}'
        sig_header = _sign_x402_header(
            self.payer_acct,
            recipient=self.recipient_acct.address,
            amount=5000,
        )
        status, resp_body, headers = _http_post(
            self.proxy_url, req_body, {"Payment-Signature": sig_header}
        )
        self.assertEqual(status, 200)
        self.assertIn("x-whitemagic-receipt", headers)
        self.assertEqual(headers["x-whitemagic-receipt"], headers["payment-receipt"])
        self.assertEqual(headers["x-whitemagic-relay-fee-usd"], "0.000500")

        receipt_hdr = headers["x-whitemagic-receipt"]
        ok, reason = verify_delivery_receipt(
            receipt_hdr,
            expected_request_bytes=req_body,
            expected_response_bytes=resp_body,
            expected_issuer_did=self.issuer_did,
        )
        self.assertTrue(ok, reason)

        receipt = decode_receipt_header(receipt_hdr)
        receipt_text = json.dumps(receipt)
        self.assertNotIn("DO_NOT_RETAIN_REQ", receipt_text)
        self.assertNotIn("SENSITIVE_UPSTREAM_RESPONSE_PAYLOAD", receipt_text)
        self.assertEqual(receipt["body"]["relay_fee_usd"], "0.000500")
        self.assertEqual(receipt["body"]["rail"], "x402-v2-base-usdc")

        # Negative controls on verification.
        bad_body_ok, bad_body_reason = verify_delivery_receipt(
            receipt_hdr, expected_request_bytes=b'{"tampered":true}'
        )
        self.assertFalse(bad_body_ok)
        self.assertEqual(bad_body_reason, "request_hash_mismatch")

        bad_resp_ok, bad_resp_reason = verify_delivery_receipt(
            receipt_hdr, expected_response_bytes=b'{"tampered":true}'
        )
        self.assertFalse(bad_resp_ok)
        self.assertEqual(bad_resp_reason, "response_hash_mismatch")

        tampered = json.loads(json.dumps(receipt))
        tampered["body"]["relay_fee_usd"] = "0.000000"
        sig_ok, sig_reason = verify_delivery_receipt(tampered)
        self.assertFalse(sig_ok)
        self.assertEqual(sig_reason, "invalid_signature")

        # CLI verify-receipt check.
        self.assertEqual(proxy_cli_main(["verify-receipt", "--receipt", receipt_hdr]), 0)
        tampered_hdr = b64u_encode(canonical_json_bytes(tampered))
        self.assertEqual(proxy_cli_main(["verify-receipt", "--receipt", tampered_hdr]), 1)

    def test_e2e_stripe_mpp_ed25519_and_hs256_session_voucher(self):
        req_body = b'{"task":"mpp-ed25519","secret":"NO_RETAIN_MPP"}'
        auth_ed = _sign_mpp_ed25519_header(
            self.mpp_did,
            self.mpp_priv,
            account=self.config.stripe_account,
            amount_micro_usd=2500,
            request_body=req_body,
        )
        status, resp_body, headers = _http_post(
            self.proxy_url, req_body, {"Authorization": auth_ed}
        )
        self.assertEqual(status, 200)
        ok, reason = verify_delivery_receipt(
            headers["payment-receipt"],
            expected_request_bytes=req_body,
            expected_response_bytes=resp_body,
        )
        self.assertTrue(ok, reason)
        receipt = decode_receipt_header(headers["payment-receipt"])
        self.assertEqual(receipt["body"]["rail"], "stripe-mpp-tempo-session")
        self.assertEqual(receipt["body"]["relay_fee_usd"], "0.000500")
        self.assertNotIn("NO_RETAIN_MPP", json.dumps(receipt))

        # Test-mode HS256 voucher path.
        req_body2 = b'{"task":"mpp-hs256"}'
        auth_hs = _sign_mpp_hs256_header(
            self.mpp_hmac_secret,
            account=self.config.stripe_account,
            amount_micro_usd=2500,
            request_body=req_body2,
        )
        status2, resp_body2, headers2 = _http_post(
            self.proxy_url, req_body2, {"Authorization": auth_hs}
        )
        self.assertEqual(status2, 200)
        ok2, reason2 = verify_delivery_receipt(
            headers2["x-whitemagic-receipt"],
            expected_request_bytes=req_body2,
            expected_response_bytes=resp_body2,
        )
        self.assertTrue(ok2, reason2)

    def test_negative_controls_x402_and_mpp_reject_with_402(self):
        body = b'{"check":"negative"}'

        # 1. Invalid x402 signature.
        bad_sig = _sign_x402_header(
            self.payer_acct,
            recipient=self.recipient_acct.address,
            amount=5000,
            corrupt_sig=True,
        )
        st, raw, _ = _http_post(self.proxy_url, body, {"Payment-Signature": bad_sig})
        self.assertEqual(st, 402)
        self.assertEqual(json.loads(raw)["error"], "invalid_x402_signature")

        # 2. Underpayment.
        under = _sign_x402_header(
            self.payer_acct, recipient=self.recipient_acct.address, amount=100
        )
        st, raw, _ = _http_post(self.proxy_url, body, {"Payment-Signature": under})
        self.assertEqual(st, 402)
        self.assertEqual(json.loads(raw)["error"], "underpayment")

        # 3. Wrong recipient.
        wrong_to = _sign_x402_header(
            self.payer_acct, recipient=Account.create().address, amount=5000
        )
        st, raw, _ = _http_post(self.proxy_url, body, {"Payment-Signature": wrong_to})
        self.assertEqual(st, 402)
        self.assertEqual(json.loads(raw)["error"], "wrong_recipient")

        # 4. Expired authorization.
        expired = _sign_x402_header(
            self.payer_acct,
            recipient=self.recipient_acct.address,
            amount=5000,
            valid_after=int(time.time()) - 300,
            valid_before=int(time.time()) - 60,
        )
        st, raw, _ = _http_post(self.proxy_url, body, {"Payment-Signature": expired})
        self.assertEqual(st, 402)
        self.assertEqual(json.loads(raw)["error"], "authorization_expired")

        # 5. x402 nonce replay.
        replay_nonce = "0x" + secrets.token_hex(32)
        first = _sign_x402_header(
            self.payer_acct,
            recipient=self.recipient_acct.address,
            amount=5000,
            nonce=replay_nonce,
        )
        st1, _, _ = _http_post(self.proxy_url, body, {"Payment-Signature": first})
        self.assertEqual(st1, 200)
        st2, raw2, _ = _http_post(self.proxy_url, body, {"Payment-Signature": first})
        self.assertEqual(st2, 402)
        self.assertEqual(json.loads(raw2)["error"], "nonce_replay")

        # 6. Invalid MPP signature.
        bad_mpp = _sign_mpp_ed25519_header(
            self.mpp_did,
            self.mpp_priv,
            account=self.config.stripe_account,
            amount_micro_usd=2500,
            request_body=body,
            corrupt_sig=True,
        )
        st, raw, _ = _http_post(self.proxy_url, body, {"Authorization": bad_mpp})
        self.assertEqual(st, 402)
        self.assertEqual(json.loads(raw)["error"], "invalid_mpp_signature")

        # 7. MPP body digest mismatch.
        mismatch_mpp = _sign_mpp_ed25519_header(
            self.mpp_did,
            self.mpp_priv,
            account=self.config.stripe_account,
            amount_micro_usd=2500,
            request_body=b'{"different":"body"}',
        )
        st, raw, _ = _http_post(self.proxy_url, body, {"Authorization": mismatch_mpp})
        self.assertEqual(st, 402)
        self.assertEqual(json.loads(raw)["error"], "request_body_hash_mismatch")

        # 8. MPP nonce replay.
        mpp_nonce = secrets.token_hex(12)
        mpp_ok = _sign_mpp_ed25519_header(
            self.mpp_did,
            self.mpp_priv,
            account=self.config.stripe_account,
            amount_micro_usd=2500,
            request_body=body,
            nonce=mpp_nonce,
        )
        st1, _, _ = _http_post(self.proxy_url, body, {"Authorization": mpp_ok})
        self.assertEqual(st1, 200)
        st2, raw2, _ = _http_post(self.proxy_url, body, {"Authorization": mpp_ok})
        self.assertEqual(st2, 402)
        self.assertEqual(json.loads(raw2)["error"], "nonce_replay")

    @unittest.skipUnless(
        os.path.isdir(CONTINUITY_REPO), "continuity-receipt repo not present locally"
    )
    def test_continuity_receipt_cross_repo_parity(self):
        """Verify our emitted receipt directly with continuity-receipt's own verifier primitives."""
        if CONTINUITY_REPO not in sys.path:
            sys.path.insert(0, CONTINUITY_REPO)
        from continuity_receipt import canon as cr_canon
        from continuity_receipt import keys as cr_keys
        from continuity_receipt import records as cr_records

        req_body = b'{"parity":"check"}'
        sig_header = _sign_x402_header(
            self.payer_acct, recipient=self.recipient_acct.address, amount=5000
        )
        st, resp_body, headers = _http_post(
            self.proxy_url, req_body, {"Payment-Signature": sig_header}
        )
        self.assertEqual(st, 200)
        receipt = decode_receipt_header(headers["x-whitemagic-receipt"])

        # Schema & body validation via continuity-receipt.
        self.assertIn(receipt["spec"], cr_records.SUPPORTED_SPECS)
        cr_records.validate_body(receipt["type"], receipt["body"], receipt["spec"])
        self.assertTrue(cr_records.validate_timestamp(receipt["issued_at"]))

        # Canonical bytes & Ed25519 signature verification via continuity-receipt.
        unsigned_bytes = cr_canon.canonical_bytes(cr_records.unsigned_view(receipt))
        self.assertTrue(
            cr_keys.verify(receipt["sig"]["key"], unsigned_bytes, receipt["sig"]["value"])
        )
        self.assertEqual(receipt["body"]["request_hash"], cr_canon.sha256_prefixed(req_body))
        self.assertEqual(receipt["body"]["response_hash"], cr_canon.sha256_prefixed(resp_body))


if __name__ == "__main__":
    unittest.main()
