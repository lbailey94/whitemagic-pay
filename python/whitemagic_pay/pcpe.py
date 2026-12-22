"""Proof-Carrying Paid Execution (PCPE v1 / wm.pcpe.v1) wrapper and 7-clause offline verifier."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
import struct
import sys
import time
from typing import Any, Callable, Collection
import uuid

_CONTINUITY_REPO = "/home/lucas/Desktop/front burner/repos/continuity-receipt"
if os.path.isdir(_CONTINUITY_REPO) and _CONTINUITY_REPO not in sys.path:
    sys.path.insert(0, _CONTINUITY_REPO)

from continuity_receipt import canon, keys, mldsa87, scitt_cose  # noqa: E402

SCHEMA_VERSION = "continuity-receipt/0.7"
PCPE_PROFILE = "wm.pcpe.v1"
DEFAULT_SANDBOX_ENGINE = "mandalaos-gate-lite"
SUPPORTED_COSE_ALGS = frozenset({-8, -19, -50})
SUPPORTED_PAYMENT_PROTOCOLS = frozenset({"x402/v2", "mpp"})
VDP_TS_RECEIPT = -4


class PcpeVetoError(ValueError):
    """Raised when the Two-Key Dual-Veto gate fails closed."""


@dataclass(frozen=True)
class PcpeVerifyResult:
    """Structured result from offline 7-clause PCPE verification (C1..C7)."""

    valid: bool
    code: str
    reason: str = ""
    alg: int | None = None
    issuer_id: str | None = None
    tx_hash: str | None = None
    policy_hash: str | None = None
    vdp_merkle_root: str | None = None


def _h384(data: bytes) -> str:
    return "sha384:" + hashlib.sha384(data).hexdigest()


def int8_forward(model_bytes: bytes, input_bytes: bytes) -> bytes:
    """Deterministic exact-int8 (i8 * i8 -> i32) matrix-vector forward pass with zero floats."""
    if not input_bytes or not model_bytes or len(model_bytes) % len(input_bytes) != 0:
        raise ValueError("model_bytes must be a non-empty multiple of input_bytes length")
    dim = len(input_bytes)
    x = [b - 256 if b >= 128 else b for b in input_bytes]
    out = bytearray()
    for off in range(0, len(model_bytes), dim):
        acc = 0
        for j in range(dim):
            w = model_bytes[off + j]
            acc += (w - 256 if w >= 128 else w) * x[j]
        out.extend(struct.pack("<i", acc))
    return bytes(out)


def eval_int8_gate(
    model_bytes: bytes,
    input_bytes: bytes,
    *,
    rust_guard_passed: bool,
    rust_guard_id: str = "wm_gen3_core::slot_supersession::can_supersede_domain",
    model_id: str = "kekkai-int8-v2",
    threshold_q15: int = 0,
    slp_commitment: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate the Two-Key Dual-Veto gate using exact-int8 arithmetic."""
    logits = int8_forward(model_bytes, input_bytes)
    score_q15 = struct.unpack("<i", logits[:4])[0]
    verdict = "allow" if (rust_guard_passed and score_q15 >= threshold_q15) else "deny"
    gate: dict[str, Any] = {
        "model_id": model_id,
        "arithmetic": "exact_int8_i32_acc",
        "weight_digest": _h384(model_bytes),
        "rust_guard_passed": bool(rust_guard_passed),
        "rust_guard_id": rust_guard_id,
        "verdict": verdict,
        "score_q15": score_q15,
        "logit_vector_digest": _h384(logits),
    }
    if slp_commitment is not None:
        gate["slp_commitment"] = slp_commitment
    return gate


def _fiat_shamir_indices(seed: str, total_layers: int, count: int) -> list[int]:
    if total_layers < 1 or count < 1 or count > total_layers:
        raise ValueError("invalid SLP layer count")
    pool = list(range(total_layers))
    chosen: list[int] = []
    ctr = 0
    while len(chosen) < count:
        digest = hashlib.sha384(f"{seed}:{ctr}".encode("utf-8")).digest()
        idx = int.from_bytes(digest[:8], "big") % len(pool)
        chosen.append(pool.pop(idx))
        ctr += 1
    return chosen


def build_slp_commitment(
    layer_activations: list[bytes],
    fiat_shamir_seed: str,
    sample_count: int = 2,
) -> dict[str, Any]:
    """Build an SLP boundary Merkle commitment with Fiat-Shamir sampled openings."""
    indices = _fiat_shamir_indices(fiat_shamir_seed, len(layer_activations), sample_count)
    root, _ = scitt_cose.build_merkle_inclusion_proof(layer_activations, 0)
    openings = []
    for idx in indices:
        _, path = scitt_cose.build_merkle_inclusion_proof(layer_activations, idx)
        openings.append({
            "layer_index": idx,
            "activation_hex": layer_activations[idx].hex(),
            "inclusion_path": [p.hex() for p in path],
        })
    return {
        "enabled": True,
        "total_layers": len(layer_activations),
        "boundary_root": "sha256:" + root.hex(),
        "sampled_layer_indices": indices,
        "fiat_shamir_seed": fiat_shamir_seed,
        "openings": openings,
    }


def _verify_slp_commitment(slp: dict[str, Any]) -> bool:
    total = slp.get("total_layers")
    indices = slp.get("sampled_layer_indices")
    seed = slp.get("fiat_shamir_seed")
    root_str = slp.get("boundary_root")
    openings = slp.get("openings")
    if (
        not isinstance(total, int)
        or isinstance(total, bool)
        or total < 1
        or not isinstance(indices, list)
        or not indices
        or not isinstance(seed, str)
        or not isinstance(root_str, str)
        or not root_str.startswith("sha256:")
        or not isinstance(openings, list)
        or len(openings) != len(indices)
    ):
        return False
    try:
        expected_root = bytes.fromhex(root_str[len("sha256:") :])
        if _fiat_shamir_indices(seed, total, len(indices)) != indices:
            return False
        for idx, op in zip(indices, openings):
            if not isinstance(op, dict) or op.get("layer_index") != idx:
                return False
            act = bytes.fromhex(op["activation_hex"])
            path = [bytes.fromhex(p) for p in op["inclusion_path"]]
            if scitt_cose.compute_merkle_root_from_proof(
                scitt_cose.merkle_leaf_hash(act), idx, total, path
            ) != expected_root:
                return False
        return True
    except (KeyError, TypeError, ValueError):
        return False


def _normalize_payment(payment_proof: str | dict[str, Any]) -> dict[str, Any]:
    if isinstance(payment_proof, str):
        raw_bytes = payment_proof.encode("ascii")
        decoded = json.loads(base64.b64decode(raw_bytes).decode("utf-8"))
        proto = decoded.get("protocol", "x402/v2")
        if proto == "mpp":
            return {
                "protocol": "mpp",
                "session_id": decoded["session_id"],
                "tx_hash": decoded.get("tx_hash") or decoded["voucher_id"],
                "amount_atomic": str(decoded.get("amount_atomic", "0")),
                "payment_response_digest": _h384(raw_bytes),
            }
        return {
            "protocol": "x402/v2",
            "caip2_network": decoded["network"],
            "tx_hash": decoded["transaction"],
            "payment_response_digest": _h384(raw_bytes),
        }
    raw_bytes = canon.canonical_bytes(payment_proof)
    proto = payment_proof.get("protocol", "mpp")
    return {
        "protocol": proto,
        "session_id": payment_proof.get("session_id", ""),
        "caip2_network": payment_proof.get("caip2_network", payment_proof.get("network", "")),
        "tx_hash": payment_proof.get("tx_hash") or payment_proof["voucher_id"],
        "amount_atomic": str(payment_proof.get("amount_atomic", "0")),
        "payment_response_digest": _h384(raw_bytes),
    }


def wrap_pcpe_receipt(
    tool: str,
    req: bytes,
    resp: bytes,
    exit_code: int,
    payment_proof: str | dict[str, Any],
    gate_res: dict[str, Any],
    policy_hash: str,
    issuer_id: str,
    signer: Any,
    *,
    alg: int = -50,
    mldsa87_public_key: bytes | None = None,
    mldsa87_provider: Any | None = None,
    landlock_abi: int = 6,
    ts_private_key: Any | None = None,
    receipt_id: str | None = None,
) -> bytes:
    """Wrap a paid, gated, Landlock-sandboxed call in a COSE_Sign1 (#6.18) wm.pcpe.v1 receipt."""
    if not gate_res.get("rust_guard_passed") or gate_res.get("verdict") != "allow":
        raise PcpeVetoError("fail-closed gate veto")
    rid = receipt_id or f"urn:uuid:{uuid.uuid4()}"
    payload = {
        "schema": SCHEMA_VERSION,
        "profile": PCPE_PROFILE,
        "receipt_id": rid,
        "issuer": {"id": issuer_id, "cose_alg": alg},
        "execution": {"tool_name": tool, "input_digest": _h384(req), "output_digest": _h384(resp), "exit_code": exit_code},
        "gate": gate_res,
        "sandbox": {"engine": DEFAULT_SANDBOX_ENGINE, "landlock_abi": landlock_abi, "policy_hash": policy_hash},
        "payment": _normalize_payment(payment_proof),
        "scitt_envelope_compliant": False,
    }
    payload_bytes = canon.canonical_bytes(payload)
    iat = int(time.time())
    if alg == -50:
        if mldsa87_public_key is None:
            raise ValueError("mldsa87_public_key is required for alg=-50")
        stmt = scitt_cose.emit_cose_sign1_statement_mldsa87(
            payload_bytes, signer, mldsa87_public_key, provider=mldsa87_provider, sub=tool, iat=iat
        )
    elif alg in (-8, -19):
        stmt = scitt_cose.emit_cose_sign1_statement(payload, signer, alg="ed25519")
    else:
        raise ValueError(f"unsupported COSE alg: {alg}")
    return attach_vdp(stmt, ts_private_key, iat=iat) if ts_private_key is not None else stmt


def attach_vdp(
    statement_cose_bytes: bytes,
    ts_private_key: Any,
    *,
    leaf_index: int = 0,
    tree_size: int = 1,
    inclusion_path: list[bytes] | tuple[bytes, ...] = (),
    iat: int = 0,
) -> bytes:
    """Attach an RFC 9942 vdp proof (hdr 396) + TS COSE receipt to a COSE_Sign1 statement."""
    prot, _unprot, payload_bstr, sig_bytes, _pmap = scitt_cose._unwrap_cose_sign1(statement_cose_bytes)
    base_stmt = scitt_cose.cbor_encode(scitt_cose.CborTag(scitt_cose.COSE_SIGN1_TAG, [prot, {}, payload_bstr, sig_bytes]))
    ts_receipt = scitt_cose.emit_scitt_receipt(
        base_stmt, ts_private_key, leaf_index=leaf_index, tree_size=tree_size, inclusion_path=inclusion_path, iat=iat
    )
    unprotected = {
        scitt_cose.HDR_VDP: {
            scitt_cose.VDP_TREE_SIZE: tree_size,
            scitt_cose.VDP_LEAF_INDEX: leaf_index,
            scitt_cose.VDP_INCLUSION_PATH: [bytes(p) for p in inclusion_path],
            VDP_TS_RECEIPT: ts_receipt,
        }
    }
    return scitt_cose.cbor_encode(scitt_cose.CborTag(scitt_cose.COSE_SIGN1_TAG, [prot, unprotected, payload_bstr, sig_bytes]))


def pcpe_paid_call(
    transport_fn: Callable[[bytes, str], tuple[bytes, int, str | dict[str, Any]]],
    tool: str,
    req: bytes,
    *,
    gate_res: dict[str, Any],
    policy_hash: str,
    issuer_id: str,
    signer: Any,
    alg: int = -50,
    mldsa87_public_key: bytes | None = None,
    mldsa87_provider: Any | None = None,
    landlock_abi: int = 6,
    ts_private_key: Any | None = None,
) -> tuple[bytes, bytes]:
    """Fail-closed paid execution wrapper: vetoes before transport, then wraps receipt."""
    if not gate_res.get("rust_guard_passed") or gate_res.get("verdict") != "allow":
        raise PcpeVetoError("fail-closed gate veto")
    resp, exit_code, payment_proof = transport_fn(req, policy_hash)
    receipt = wrap_pcpe_receipt(
        tool, req, resp, exit_code, payment_proof, gate_res, policy_hash, issuer_id, signer,
        alg=alg, mldsa87_public_key=mldsa87_public_key, mldsa87_provider=mldsa87_provider,
        landlock_abi=landlock_abi, ts_private_key=ts_private_key,
    )
    return resp, receipt


def _reject(code: str, reason: str, **kw: Any) -> PcpeVerifyResult:
    return PcpeVerifyResult(valid=False, code=f"REJECT({code})", reason=reason, **kw)


def verify_pcpe_receipt(
    receipt_bytes: bytes,
    *,
    model_bytes: bytes,
    input_bytes: bytes,
    allowed_policies: Collection[str],
    expected_issuer_id: str | None = None,
    issuer_public_key: bytes | None = None,
    mldsa87_provider: Any | None = None,
    expected_output_bytes: bytes | None = None,
    ts_pubkey_did: str | None = None,
    external_aad: bytes = b"",
) -> PcpeVerifyResult:
    """Offline 7-clause fail-closed verifier (C1..C7) for wm.pcpe.v1 receipts."""
    # C1: Deterministic CBOR RFC 8949 §4.2 + outer tag #6.18 + JCS JSON payload
    try:
        protected_bstr, unprotected, payload_bstr, sig_bytes, protected_map = scitt_cose._unwrap_cose_sign1(receipt_bytes)
        payload = json.loads(payload_bstr.decode("utf-8"))
        if not isinstance(payload, dict) or canon.canonical_bytes(payload) != payload_bstr:
            return _reject("C1", "payload_not_jcs_canonical")
    except (scitt_cose.CborError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return _reject("C1", f"cbor_or_jcs_invalid:{exc}")

    # C2: Key-identity & PQ agility binding
    alg = protected_map.get(scitt_cose.HDR_ALG)
    if not isinstance(alg, int) or isinstance(alg, bool) or alg not in SUPPORTED_COSE_ALGS:
        return _reject("C2", f"unsupported_alg:{alg}")
    kid_raw = protected_map.get(scitt_cose.HDR_KID)
    cwt = protected_map.get(scitt_cose.HDR_CWT_CLAIMS)
    issuer_obj = payload.get("issuer")
    if not isinstance(kid_raw, bytes) or not isinstance(cwt, dict) or not isinstance(issuer_obj, dict):
        return _reject("C2", "missing_kid_cwt_or_issuer")
    try:
        kid = kid_raw.decode("utf-8")
    except UnicodeDecodeError:
        return _reject("C2", "invalid_kid_utf8")
    if payload.get("schema") != SCHEMA_VERSION or payload.get("profile") != PCPE_PROFILE:
        return _reject("C2", "schema_or_profile_mismatch", alg=alg, issuer_id=kid)
    if cwt.get(scitt_cose.CWT_ISS) != kid or issuer_obj.get("id") != kid:
        return _reject("C2", "cwt_iss_payload_kid_mismatch", alg=alg, issuer_id=kid)
    if expected_issuer_id is not None and kid != expected_issuer_id:
        return _reject("C2", "unexpected_issuer_id", alg=alg, issuer_id=kid)
    if alg == -50:
        if issuer_public_key is None or len(issuer_public_key) != mldsa87.ML_DSA_87_PUBLIC_KEY_LEN:
            return _reject("C2", "invalid_mldsa87_pubkey_length", alg=alg, issuer_id=kid)
        if kid != mldsa87.mldsa87_kid_from_pubkey(issuer_public_key):
            return _reject("C2", "mldsa87_kid_pubkey_mismatch", alg=alg, issuer_id=kid)
        if len(sig_bytes) != mldsa87.ML_DSA_87_SIGNATURE_LEN:
            return _reject("C2", "invalid_mldsa87_sig_length", alg=alg, issuer_id=kid)
    else:
        try:
            keys.did_key_to_pubkey(kid)
        except ValueError as exc:
            return _reject("C2", f"invalid_ed25519_did_key:{exc}", alg=alg, issuer_id=kid)
        if len(sig_bytes) != 64:
            return _reject("C2", "invalid_ed25519_sig_length", alg=alg, issuer_id=kid)

    # C3: Signature validity over Sig_structure
    to_sign = scitt_cose._sig_structure(protected_bstr, payload_bstr, external_aad)
    if alg == -50:
        active_provider = mldsa87_provider if mldsa87_provider is not None else mldsa87.get_mldsa87_provider()
        if active_provider is None:
            return _reject("C3", "mldsa87_provider_not_configured", alg=alg, issuer_id=kid)
        ok, err_code = mldsa87.mldsa87_verify_bound(kid, issuer_public_key, to_sign, sig_bytes, provider=active_provider)
        if not ok:
            return _reject("C3", err_code or "bad_mldsa87_signature", alg=alg, issuer_id=kid)
    else:
        if not keys.verify_with_alg("ed25519", kid, to_sign, keys.b64u(sig_bytes)):
            return _reject("C3", "bad_ed25519_signature", alg=alg, issuer_id=kid)

    # C4: Deterministic exact-int8 gate replay
    gate = payload.get("gate")
    if not isinstance(gate, dict) or gate.get("arithmetic") != "exact_int8_i32_acc":
        return _reject("C4", "invalid_gate_metadata", alg=alg, issuer_id=kid)
    if gate.get("rust_guard_passed") is not True or gate.get("verdict") != "allow":
        return _reject("C4", "gate_veto_active", alg=alg, issuer_id=kid)
    if _h384(model_bytes) != gate.get("weight_digest"):
        return _reject("C4", "weight_digest_mismatch", alg=alg, issuer_id=kid)
    try:
        replayed_logits = int8_forward(model_bytes, input_bytes)
    except ValueError as exc:
        return _reject("C4", f"int8_forward_failed:{exc}", alg=alg, issuer_id=kid)
    if _h384(replayed_logits) != gate.get("logit_vector_digest"):
        return _reject("C4", "logit_vector_digest_mismatch", alg=alg, issuer_id=kid)

    # C5: Optional SLP boundary Merkle opening check
    slp = gate.get("slp_commitment")
    if isinstance(slp, dict) and slp.get("enabled") is True:
        if not _verify_slp_commitment(slp):
            return _reject("C5", "slp_boundary_verification_failed", alg=alg, issuer_id=kid)

    # C6: Sandbox & payment binding
    sandbox = payload.get("sandbox")
    payment = payload.get("payment")
    execution = payload.get("execution")
    if not isinstance(sandbox, dict) or not isinstance(payment, dict) or not isinstance(execution, dict):
        return _reject("C6", "missing_sandbox_payment_or_execution", alg=alg, issuer_id=kid)
    policy_hash = sandbox.get("policy_hash")
    if not isinstance(policy_hash, str) or policy_hash not in allowed_policies:
        return _reject("C6", "disallowed_sandbox_policy", alg=alg, issuer_id=kid)
    tx_hash = payment.get("tx_hash")
    if payment.get("protocol") not in SUPPORTED_PAYMENT_PROTOCOLS or not isinstance(tx_hash, str) or not tx_hash:
        return _reject("C6", "invalid_payment_binding", alg=alg, issuer_id=kid, policy_hash=policy_hash)
    if execution.get("input_digest") != _h384(input_bytes):
        return _reject("C6", "input_digest_mismatch", alg=alg, issuer_id=kid, tx_hash=tx_hash, policy_hash=policy_hash)
    out_digest = execution.get("output_digest")
    if expected_output_bytes is not None:
        if out_digest != _h384(expected_output_bytes):
            return _reject("C6", "output_digest_mismatch", alg=alg, issuer_id=kid, tx_hash=tx_hash, policy_hash=policy_hash)
    elif not isinstance(out_digest, str) or not out_digest.startswith("sha384:"):
        return _reject("C6", "missing_output_digest", alg=alg, issuer_id=kid, tx_hash=tx_hash, policy_hash=policy_hash)

    # C7: BYO-TS Inclusion (RFC 9942 vdp hdr 396)
    vdp_root: str | None = None
    if scitt_cose.HDR_VDP in unprotected:
        vdp = unprotected[scitt_cose.HDR_VDP]
        if not ts_pubkey_did or not isinstance(vdp, dict):
            return _reject("C7", "missing_ts_pubkey_or_invalid_vdp", alg=alg, issuer_id=kid, tx_hash=tx_hash, policy_hash=policy_hash)
        ts_receipt = vdp.get(VDP_TS_RECEIPT)
        if not isinstance(ts_receipt, bytes):
            return _reject("C7", "missing_ts_receipt_in_vdp", alg=alg, issuer_id=kid, tx_hash=tx_hash, policy_hash=policy_hash)
        base_stmt = scitt_cose.cbor_encode(scitt_cose.CborTag(scitt_cose.COSE_SIGN1_TAG, [protected_bstr, {}, payload_bstr, sig_bytes]))
        ts_res = scitt_cose.verify_scitt_receipt(ts_receipt, base_stmt, ts_pubkey_did)
        if not ts_res.valid:
            return _reject("C7", "ts_receipt_invalid:" + ",".join(ts_res.errors), alg=alg, issuer_id=kid, tx_hash=tx_hash, policy_hash=policy_hash)
        try:
            computed = scitt_cose.compute_merkle_root_from_proof(
                scitt_cose.merkle_leaf_hash(base_stmt),
                vdp[scitt_cose.VDP_LEAF_INDEX],
                vdp[scitt_cose.VDP_TREE_SIZE],
                vdp[scitt_cose.VDP_INCLUSION_PATH],
            )
        except (KeyError, TypeError, ValueError) as exc:
            return _reject("C7", f"vdp_merkle_fold_failed:{exc}", alg=alg, issuer_id=kid, tx_hash=tx_hash, policy_hash=policy_hash)
        vdp_root = "sha256:" + computed.hex()
        if vdp_root != ts_res.merkle_root:
            return _reject("C7", "vdp_merkle_root_mismatch", alg=alg, issuer_id=kid, tx_hash=tx_hash, policy_hash=policy_hash)

    return PcpeVerifyResult(
        valid=True,
        code="OK",
        alg=alg,
        issuer_id=kid,
        tx_hash=tx_hash,
        policy_hash=policy_hash,
        vdp_merkle_root=vdp_root,
    )
