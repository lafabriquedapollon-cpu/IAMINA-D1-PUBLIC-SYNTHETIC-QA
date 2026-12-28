"""Test-only native subject binding for a common-origin vault recipe.

No account is remapped, no access is granted, and no issuer is implemented.
The official native fixture creates the subject in the isolated test database.
The future vault fixture must use the returned binding verbatim.
"""
import base64
import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.d1_provision_authority import _qualification
from core.d1_webauthn_verifier import _one_cbor, _cose
from core.d1_prf_authority_candidate import OWNERS, canonical
from core.models import D1AccountBirth, D1WebAuthnCredential
from core.native_auth import verify_native_token
from core.tests import test_d1_account_birth as birth
from core.tests import test_d1_provision_authority as native

COMMON_ORIGIN = "https://iamina-web.example.invalid"
COMMON_RP = "iamina-web.example.invalid"

@dataclass(frozen=True)
class NativeSubject:
    owner: int
    origin: str
    binding: str
    credential_digest: str

def _require(ok):
    if not ok:
        raise ValueError("common qualification subject refused")

def _b64(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")

def native_credential_spki(credential):
    # Use the same normalization as the historical native receipt authority.
    cose = _one_cbor(bytes(credential.public_key))
    _cose(cose)
    key = ec.EllipticCurvePublicNumbers(
        int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-3], "big"),
        ec.SECP256R1(),
    ).public_key()
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)

def verified_native_subject(user, native_token):
    """Read the actual native authenticated subject and enrolled credential."""
    _qualification(COMMON_ORIGIN)
    authenticated = verify_native_token(native_token)
    _require(authenticated.pk == user.pk and user.pk in OWNERS)
    birth_row = D1AccountBirth.objects.get(owner_id=user.pk)
    credential = D1WebAuthnCredential.objects.get(owner_id=user.pk)
    _require(birth_row.origin == credential.origin == COMMON_ORIGIN)
    _require(not birth_row.held and not credential.held)
    _require(birth_row.profile_anchor == credential.profile_anchor)
    raw, spki = bytes(credential.credential_id), native_credential_spki(credential)
    public_key=serialization.load_der_public_key(spki)
    _require(isinstance(public_key,ec.EllipticCurvePublicKey)
             and isinstance(public_key.curve,ec.SECP256R1))
    _require(public_key.public_bytes(serialization.Encoding.DER,
             serialization.PublicFormat.SubjectPublicKeyInfo)==spki)
    return NativeSubject(user.pk,COMMON_ORIGIN,
        canonical([_b64(raw),_b64(spki),COMMON_RP,COMMON_ORIGIN]),
        hashlib.sha256(len(raw).to_bytes(4,"big")+raw+spki).hexdigest())

def create_common_native_fixture(label):
    """Future isolated pytest recipe only; never called from a product route.

    The official fixture must allocate the allowed synthetic account at birth.
    If the database allocator creates a different id, this refuses rather than
    rewriting or mapping it. The virtual authenticator stays in the test only.
    """
    _qualification(COMMON_ORIGIN)
    user = birth.create(label)
    token, authenticator = native.enrolled(user)
    subject = verified_native_subject(user,token)
    return subject,user,token,authenticator
