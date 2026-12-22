"""Positive smoke vectors and C1..C7 negative-control tests for wm.pcpe.v1."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PYTHON_SRC = os.path.join(REPO_ROOT, "python")
CONTINUITY_REPO = "/home/lucas/Desktop/front burner/repos/continuity-receipt"
for p in (PYTHON_SRC, CONTINUITY_REPO):
    if p not in sys.path:
        sys.path.insert(0, p)

from continuity_receipt import canon, keys, mldsa87, scitt_cose  # noqa: E402
from whitemagic_pay.pcpe import (  # noqa: E402
    PcpeVetoError,
    build_slp_commitment,
    eval_int8_gate,
    int8_forward,
    pcpe_paid_call,
    verify_pcpe_receipt,
    wrap_pcpe_receipt,
)


def _h384(data: bytes) -> str:
    return "sha384:" + hashlib.sha384(data).hexdigest()


class PcpeV1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.provider = mldsa87.DeterministicMockMlDsa87Provider()
        mldsa87.register_mldsa87_provider(cls.provider)
        cls.mldsa_seed = hashlib.sha256(b"pcpe-test-mldsa87-seed").digest()
        cls.mldsa_pub = cls.provider.derive_public_key(cls.mldsa_seed)
        cls.mldsa_kid = mldsa87.mldsa87_kid_from_pubkey(cls.mldsa_pub)

        cls.ed_did, cls.ed_priv = keys.generate(keys.deterministic_seed("pcpe-ed25519"))
        cls.ts_did, cls.ts_priv = keys.generate(keys.deterministic_seed("pcpe-ts-ed25519"))

        cls.input_bytes = bytes([10, 20, 30, 40])
        # 2x4 int8 weight matrix: row 0 = [10, 10, 10, 10] -> dot=1000 >= 0; row 1 = [1, 2, 3, 4] -> dot=300
        cls.model_bytes = bytes([10, 10, 10, 10, 1, 2, 3, 4])
        cls.resp_bytes = b'{"ok":true,"status":"executed"}'
        cls.policy_hash = _h384(b"mandalaos-gate-lite:landlock-abi6:strict")
        cls.allowed_policies = {cls.policy_hash}

        cls.x402_hdr_b64 = base64.b64encode(
            json.dumps(
                {
                    "success": True,
                    "network": "eip155:8453",
                    "transaction": "0x9c8b7a6543210fedcba9876543210fedcba9876543210fedcba9876543210fe",
                }
            ).encode("utf-8")
        ).decode("ascii")

    @classmethod
    def tearDownClass(cls):
        mldsa87.clear_mldsa87_provider()

    def _make_gate(self, *, rust_guard_passed: bool = True, with_slp: bool = False) -> dict:
        slp = None
        if with_slp:
            slp = build_slp_commitment(
                [b"layer0:act", b"layer1:act", b"layer2:act", b"layer3:act"],
                _h384(b"fs-seed-v1"),
                sample_count=2,
            )
        return eval_int8_gate(
            self.model_bytes,
            self.input_bytes,
            rust_guard_passed=rust_guard_passed,
            slp_commitment=slp,
        )

    def _emit_valid_mldsa87_vdp(self) -> bytes:
        gate = self._make_gate(rust_guard_passed=True, with_slp=True)
        return wrap_pcpe_receipt(
            "mcp://api.example.com/v1/gate/inspect",
            self.input_bytes,
            self.resp_bytes,
            0,
            self.x402_hdr_b64,
            gate,
            self.policy_hash,
            self.mldsa_kid,
            self.mldsa_seed,
            alg=-50,
            mldsa87_public_key=self.mldsa_pub,
            mldsa87_provider=self.provider,
            ts_private_key=self.ts_priv,
        )

    def test_positive_x402_mldsa87_slp_vdp_passes_c1_to_c7(self):
        receipt = self._emit_valid_mldsa87_vdp()
        res = verify_pcpe_receipt(
            receipt,
            model_bytes=self.model_bytes,
            input_bytes=self.input_bytes,
            allowed_policies=self.allowed_policies,
            expected_issuer_id=self.mldsa_kid,
            issuer_public_key=self.mldsa_pub,
            mldsa87_provider=self.provider,
            expected_output_bytes=self.resp_bytes,
            ts_pubkey_did=self.ts_did,
        )
        self.assertTrue(res.valid, res)
        self.assertEqual(res.code, "OK")
        self.assertEqual(res.alg, -50)
        self.assertEqual(res.issuer_id, self.mldsa_kid)
        self.assertEqual(res.policy_hash, self.policy_hash)
        self.assertIsNotNone(res.vdp_merkle_root)

    def test_positive_mpp_ed25519_pcpe_paid_call(self):
        gate = self._make_gate(rust_guard_passed=True, with_slp=False)
        mpp_voucher = {
            "protocol": "mpp",
            "session_id": "sess_019412ab",
            "voucher_id": "vch_99887766",
            "amount_atomic": "2500",
        }
        out, receipt = pcpe_paid_call(
            lambda _req, _pol: (self.resp_bytes, 0, mpp_voucher),
            "mcp://api.example.com/v1/mpp/call",
            self.input_bytes,
            gate_res=gate,
            policy_hash=self.policy_hash,
            issuer_id=self.ed_did,
            signer=self.ed_priv,
            alg=-8,
        )
        self.assertEqual(out, self.resp_bytes)
        res = verify_pcpe_receipt(
            receipt,
            model_bytes=self.model_bytes,
            input_bytes=self.input_bytes,
            allowed_policies=self.allowed_policies,
            expected_issuer_id=self.ed_did,
            expected_output_bytes=self.resp_bytes,
        )
        self.assertTrue(res.valid, res)
        self.assertEqual(res.code, "OK")
        self.assertEqual(res.alg, -8)
        self.assertEqual(res.tx_hash, "vch_99887766")

    def test_gate_veto_fails_closed_before_transport(self):
        called = False

        def _transport(_req, _pol):
            nonlocal called
            called = True
            return self.resp_bytes, 0, self.x402_hdr_b64

        bad_gate = self._make_gate(rust_guard_passed=False)
        with self.assertRaises(PcpeVetoError):
            pcpe_paid_call(
                _transport,
                "mcp://api.example.com/v1/gate/inspect",
                self.input_bytes,
                gate_res=bad_gate,
                policy_hash=self.policy_hash,
                issuer_id=self.ed_did,
                signer=self.ed_priv,
                alg=-8,
            )
        self.assertFalse(called)

        deny_gate = dict(self._make_gate(rust_guard_passed=True), verdict="deny")
        with self.assertRaises(PcpeVetoError):
            wrap_pcpe_receipt(
                "mcp://api.example.com/v1/gate/inspect",
                self.input_bytes,
                self.resp_bytes,
                0,
                self.x402_hdr_b64,
                deny_gate,
                self.policy_hash,
                self.ed_did,
                self.ed_priv,
                alg=-8,
            )

    def test_reject_c1_invalid_cbor_or_non_canonical_jcs(self):
        res_bad_cbor = verify_pcpe_receipt(
            b"\xff\x00not-cbor",
            model_bytes=self.model_bytes,
            input_bytes=self.input_bytes,
            allowed_policies=self.allowed_policies,
        )
        self.assertFalse(res_bad_cbor.valid)
        self.assertEqual(res_bad_cbor.code, "REJECT(C1)")

        # Non-JCS payload (unsorted keys / whitespace) inside valid COSE_Sign1 tag 18
        non_jcs = b'{ "z": 1, "a": 2 }'
        stmt = scitt_cose.emit_cose_sign1_statement_mldsa87(
            non_jcs, self.mldsa_seed, self.mldsa_pub, provider=self.provider
        )
        res_non_jcs = verify_pcpe_receipt(
            stmt,
            model_bytes=self.model_bytes,
            input_bytes=self.input_bytes,
            allowed_policies=self.allowed_policies,
            issuer_public_key=self.mldsa_pub,
            mldsa87_provider=self.provider,
        )
        self.assertFalse(res_non_jcs.valid)
        self.assertEqual(res_non_jcs.code, "REJECT(C1)")

    def test_reject_c2_key_identity_and_pq_binding(self):
        receipt = self._emit_valid_mldsa87_vdp()
        # Wrong public key length for ML-DSA-87 (-50)
        res = verify_pcpe_receipt(
            receipt,
            model_bytes=self.model_bytes,
            input_bytes=self.input_bytes,
            allowed_policies=self.allowed_policies,
            issuer_public_key=b"\x00" * 32,
            mldsa87_provider=self.provider,
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.code, "REJECT(C2)")

        # cwt.iss != payload.issuer.id
        prot, unprot, payload_bstr, sig, pmap = scitt_cose._unwrap_cose_sign1(receipt)
        payload = json.loads(payload_bstr.decode("utf-8"))
        payload["issuer"]["id"] = "urn:cpr:akp:ml-dsa-87:sha384:mismatch"
        bad_payload_bstr = canon.canonical_bytes(payload)
        tampered = scitt_cose.cbor_encode(scitt_cose.CborTag(18, [prot, unprot, bad_payload_bstr, sig]))
        res2 = verify_pcpe_receipt(
            tampered,
            model_bytes=self.model_bytes,
            input_bytes=self.input_bytes,
            allowed_policies=self.allowed_policies,
            issuer_public_key=self.mldsa_pub,
            mldsa87_provider=self.provider,
        )
        self.assertFalse(res2.valid)
        self.assertEqual(res2.code, "REJECT(C2)")

    def test_reject_c3_bad_signature(self):
        receipt = self._emit_valid_mldsa87_vdp()
        prot, unprot, payload_bstr, sig, _pmap = scitt_cose._unwrap_cose_sign1(receipt)
        bad_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        tampered = scitt_cose.cbor_encode(scitt_cose.CborTag(18, [prot, unprot, payload_bstr, bad_sig]))
        res = verify_pcpe_receipt(
            tampered,
            model_bytes=self.model_bytes,
            input_bytes=self.input_bytes,
            allowed_policies=self.allowed_policies,
            issuer_public_key=self.mldsa_pub,
            mldsa87_provider=self.provider,
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.code, "REJECT(C3)")

    def test_reject_c4_gate_replay_mismatch(self):
        receipt = self._emit_valid_mldsa87_vdp()
        wrong_model = bytes([1, 1, 1, 1, 1, 1, 1, 1])
        res = verify_pcpe_receipt(
            receipt,
            model_bytes=wrong_model,
            input_bytes=self.input_bytes,
            allowed_policies=self.allowed_policies,
            issuer_public_key=self.mldsa_pub,
            mldsa87_provider=self.provider,
            ts_pubkey_did=self.ts_did,
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.code, "REJECT(C4)")

    def test_reject_c5_slp_boundary_tamper(self):
        gate = self._make_gate(rust_guard_passed=True, with_slp=True)
        gate["slp_commitment"]["sampled_layer_indices"] = [0, 1]
        receipt = wrap_pcpe_receipt(
            "mcp://api.example.com/v1/gate/inspect",
            self.input_bytes,
            self.resp_bytes,
            0,
            self.x402_hdr_b64,
            gate,
            self.policy_hash,
            self.ed_did,
            self.ed_priv,
            alg=-8,
        )
        res = verify_pcpe_receipt(
            receipt,
            model_bytes=self.model_bytes,
            input_bytes=self.input_bytes,
            allowed_policies=self.allowed_policies,
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.code, "REJECT(C5)")

    def test_reject_c6_sandbox_policy_and_payment_binding(self):
        receipt = self._emit_valid_mldsa87_vdp()
        res_pol = verify_pcpe_receipt(
            receipt,
            model_bytes=self.model_bytes,
            input_bytes=self.input_bytes,
            allowed_policies={"sha384:other-policy"},
            issuer_public_key=self.mldsa_pub,
            mldsa87_provider=self.provider,
            ts_pubkey_did=self.ts_did,
        )
        self.assertFalse(res_pol.valid)
        self.assertEqual(res_pol.code, "REJECT(C6)")

        res_out = verify_pcpe_receipt(
            receipt,
            model_bytes=self.model_bytes,
            input_bytes=self.input_bytes,
            allowed_policies=self.allowed_policies,
            issuer_public_key=self.mldsa_pub,
            mldsa87_provider=self.provider,
            expected_output_bytes=b'{"tampered":true}',
            ts_pubkey_did=self.ts_did,
        )
        self.assertFalse(res_out.valid)
        self.assertEqual(res_out.code, "REJECT(C6)")

    def test_reject_c7_vdp_merkle_or_ts_key_mismatch(self):
        receipt = self._emit_valid_mldsa87_vdp()
        wrong_ts_did, _ = keys.generate(keys.deterministic_seed("wrong-ts"))
        res = verify_pcpe_receipt(
            receipt,
            model_bytes=self.model_bytes,
            input_bytes=self.input_bytes,
            allowed_policies=self.allowed_policies,
            issuer_public_key=self.mldsa_pub,
            mldsa87_provider=self.provider,
            expected_output_bytes=self.resp_bytes,
            ts_pubkey_did=wrong_ts_did,
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.code, "REJECT(C7)")


if __name__ == "__main__":
    unittest.main()
