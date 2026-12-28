"""QA-only native/vault terminal verifier, deliberately not mounted.

This candidate contains no issuer, credential creation, admission grant, or
origin override. A genuine same-origin vault provider and browser terminal
witness are prerequisites, not fabricated by this module.
"""
import base64
import hashlib
import json
from dataclasses import dataclass
from enum import Enum

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from core.d1_provision_authority import _qualification
from core.d1_prf_authority_candidate import PURPOSE, ticket_bytes
from core.models import D1ProvisionOperation, D1WebAuthnCredential
from core.tests.d1_native_receipt_independent import verify as verify_native
from core.tests.qualification.d1_common_origin_subject import native_credential_spki

COMMON_ORIGIN = "https://iamina-web.example.invalid"

class Outcome(Enum):
    REFUSED = "refused"
    HOLD_BROWSER_TERMINAL = "hold_browser_terminal"
    HOLD_COMMON_ATTESTATION = "hold_common_attestation"

@dataclass(frozen=True)
class TerminalEvidence:
    native_receipt: str
    native_signature: bytes
    vault_ticket: dict
    vault_signature: bytes

def _require(ok):
    if not ok:
        raise ValueError("qualification refused")

def _decode_b64url(raw):
    _require(type(raw) is str and bool(raw))
    value = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    _require(base64.urlsafe_b64encode(value).decode("ascii").rstrip("=") == raw)
    return value

def inspect_terminals(evidence, *, native_public_key, vault_public_key,
                      vault_context, vault_authority, browser_terminal_reader=None):
    """Read-only proof comparison. Never produces admission or an attestation.

    All providers and public keys must be owned by the isolated test fixture.
    No endpoint accepts them from an external caller. Existing historical
    authorities cannot satisfy this common-origin contract; they remain intact.
    """
    try:
        _qualification(COMMON_ORIGIN)
        fields = json.loads(evidence.native_receipt)
        _require(type(fields) is list and len(fields) == 13)
        row = D1ProvisionOperation.objects.get(owner_id=fields[1],
                                               operation_id=fields[8])
        credential = D1WebAuthnCredential.objects.get(owner_id=row.owner_id)
        _require(row.redeemed is True and row.origin == COMMON_ORIGIN)
        native_ticket = json.loads(row.ticket)
        cred_id = bytes(credential.credential_id)
        cred_spki = native_credential_spki(credential)
        binding_digest = hashlib.sha256(len(cred_id).to_bytes(4,"big") +
                                        cred_id + cred_spki).hexdigest()
        pub = native_public_key.public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)
        verify_native({
            "receipt": evidence.native_receipt,
            "signature": evidence.native_signature.hex(),
            "spki": base64.b64encode(pub).decode("ascii"),
            "expected_prefix": [
              "IAMINA-D1-NATIVE-PROVISION-QUALIFICATION-REDEEMED-V2",
              row.owner_id, row.profile_anchor, row.origin, row.session_digest,
              row.credential_digest, binding_digest, row.birth_nonce,
              row.operation_id, hashlib.sha256(row.ticket.encode("ascii")).hexdigest(),
            ],
            "terminal_redeemed": row.redeemed,
            "ticket_proof_id": native_ticket[7],
            "ticket_issued": native_ticket[9], "ticket_expires": native_ticket[10],
        })
        t = evidence.vault_ticket
        canonical = ticket_bytes(t)
        _require(t["version"] == 1 and t["purpose"] == PURPOSE)
        scope = vault_context.fields(COMMON_ORIGIN)
        _require(all(t[k] == value for k,value in scope.items()))
        binding = json.loads(t["binding"])
        _require(t["owner"] == row.owner_id and binding[3] == COMMON_ORIGIN)
        _require(_decode_b64url(binding[0]) == cred_id and
                 _decode_b64url(binding[1]) == cred_spki)
        _require(isinstance(vault_public_key,ec.EllipticCurvePublicKey) and
                 isinstance(vault_public_key.curve,ec.SECP256R1))
        sig = evidence.vault_signature
        _require(type(sig) is bytes and len(sig) == 64)
        vault_public_key.verify(encode_dss_signature(
            int.from_bytes(sig[:32],"big"),int.from_bytes(sig[32:],"big")),
            canonical,ec.ECDSA(hashes.SHA256()))
        # Existing authority itself enforces its pinned origin and exact context.
        # This must not be replaced by a boolean asserted by the browser.
        _require(vault_authority.status(vault_context,t["operationId"]) == "redeemed")
        if browser_terminal_reader is None:
            return Outcome.HOLD_BROWSER_TERMINAL
        # No browser terminal provider or jointly signed binding is yet qualified.
        # Never infer success from a supplied reader or from a redeemed server row.
        return Outcome.HOLD_COMMON_ATTESTATION
    except Exception:
        return Outcome.REFUSED
