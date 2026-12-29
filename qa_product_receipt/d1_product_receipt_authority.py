"""Candidate product setup-evidence receipt authority (internal, not routed).

This service independently verifies a native WebAuthn assertion in the
existing server transaction AND the product setup journal/birth policy.
A receipt is signed evidence of these checks only. It is not a grant to
provision a vault, to recover a key, or to admit a runtime. No qualification
authority, signing identity, ticket, or proof-only boolean is accepted.
"""
from dataclasses import dataclass
import hashlib
import json
import secrets
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings
from django.db import connection
from core.d1_session_proof import _now
from core.d1_webauthn_identity import _begin, _finish, _run, _require
from core.d1_webauthn_verifier import WebAuthnRefused
from core.models import (
    D1AccountBirth, D1ProductReceiptAttempt, D1ProductSetupJournal,
    D1ProvisionOperation, D1VaultInventory, D1WebAuthnCeremony,
    D1WebAuthnCredential,
)

DOMAIN = "IAMINA-D1-PRODUCT-SETUP-EVIDENCE-V1"
TTL_SECONDS = 120


def _refused():
    return WebAuthnRefused("D1_PRODUCT_SETUP_EVIDENCE_REFUSED")


def _hex64(value):
    return isinstance(value, str) and len(value)==64 and all(c in "0123456789abcdef" for c in value)


def _canonical(fields):
    return json.dumps(fields, sort_keys=True, separators=(",",":"), ensure_ascii=True).encode("ascii")


def _key_id(public_key):
    _require(isinstance(public_key, ec.EllipticCurvePublicKey) and
             public_key.curve.name == "secp256r1")
    data = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(data).hexdigest()


def _credential_digest(credential):
    cid = bytes(credential.credential_id)
    public = bytes(credential.public_key)
    return hashlib.sha256(b"IAMINA-PRODUCT-CREDENTIAL-V1" +
        len(cid).to_bytes(4,"big") + cid + public).hexdigest()


def _session_commitment(digest):
    _require(_hex64(digest))
    return hashlib.sha256(b'IAMINA-PRODUCT-SESSION-V1'+digest.encode('ascii')).hexdigest()


def _require_monotonic_guards():
    _require(connection.vendor=="postgresql" and connection.in_atomic_block)
    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT count(*) FROM pg_catalog.pg_trigger
             WHERE NOT tgisinternal AND tgenabled IN ('O','A')
               AND ((tgrelid=pg_catalog.to_regclass(%s)
                     AND tgname='core_d1_product_journal_guard')
                 OR (tgrelid=pg_catalog.to_regclass(%s)
                     AND tgname='core_d1_product_receipt_guard')
                 OR (tgrelid=pg_catalog.to_regclass(%s)
                     AND tgname IN ('core_d1_birth_receipt_guard','core_d1_provision_birth_guard')))
               AND current_setting('session_replication_role')='origin'
        """,[D1ProductSetupJournal._meta.db_table,D1ProductReceiptAttempt._meta.db_table,
              D1AccountBirth._meta.db_table])
        _require(cursor.fetchone()[0]==4)


@dataclass(frozen=True, slots=True)
class ProductSetupEvidence:
    payload: bytes
    signature: bytes
    # These flags are a statement of scope. They are never authorization.
    provisioning_authorized: bool = False
    admission_authorized: bool = False


class ProductSetupReceiptAuthority:
    """Trusted server-side composition only; externally configured issuer."""

    def __init__(self, *, signing_key, origin):
        _require(isinstance(signing_key,ec.EllipticCurvePrivateKey) and
                 signing_key.curve.name == "secp256r1")
        self._signing_key=signing_key
        self._issuer=_key_id(signing_key.public_key())
        self._origin=origin

    def _enabled(self):
        _require(getattr(settings,"IAMINA_D1_PRODUCT_RECEIPT_ENABLED",False) is True
                 and getattr(settings,"IAMINA_D1_HTTP_MODE",None)=="admission"
                 and self._origin == getattr(settings,"IAMINA_D1_WEB_ORIGIN",None)
                 and self._issuer == getattr(settings,"IAMINA_D1_PRODUCT_RECEIPT_ISSUER_KEY_ID",None))

    def _policy(self, user, profile, credential):
        self._enabled()
        _require_monotonic_guards()
        birth=D1AccountBirth.objects.select_for_update().filter(owner_id=user.pk).first()
        journal=D1ProductSetupJournal.objects.select_for_update().filter(owner_id=user.pk).first()
        inventory=D1VaultInventory.objects.select_for_update().filter(owner_id=user.pk).first()
        _require(birth is not None and not birth.held and not birth.provision_started
                 and birth.profile_anchor==profile.pk and birth.origin==self._origin
                 and journal is not None and journal.state==journal.State.PENDING
                 and journal.birth_anchor==birth.pk and journal.profile_anchor==profile.pk
                 and journal.origin==self._origin and journal.auth_version==profile.auth_token_version
                 and credential is not None and not credential.held
                 and credential.owner_id==user.pk and credential.profile_anchor==profile.pk
                 and credential.origin==self._origin and credential.created_at>=journal.created_at
                 and (inventory is None or inventory.state==inventory.State.UNKNOWN)
                 and not D1ProvisionOperation.objects.filter(owner_id=user.pk).exists())
        return journal

    def begin(self, token, password):
        """Initiate an explicit product evidence operation; no grant or receipt."""
        self._enabled()
        operation=secrets.token_hex(32)

        def reserve_product_attempt(user, profile, digest, credential):
            journal=self._policy(user,profile,credential)
            _require(not D1ProductReceiptAttempt.objects.filter(owner_id=user.pk).exists())
            D1ProductReceiptAttempt.objects.create(owner_id=user.pk,
                journal_anchor=journal.pk, auth_version=profile.auth_token_version,
                origin=self._origin,operation_id=operation,session_digest=digest,
                issuer_key_id=self._issuer)

        # Use the normal assertion verifier. The independent product attempt
        # below binds the exact ceremony, not a generic proof-only response.
        opts=_begin(token,password,self._origin,"assert",guard=reserve_product_attempt)

        def bind_exact_ceremony(user,profile,digest):
            credential=D1WebAuthnCredential.objects.select_for_update().filter(owner_id=user.pk).first()
            journal=self._policy(user,profile,credential)
            attempt=D1ProductReceiptAttempt.objects.select_for_update().filter(owner_id=user.pk).first()
            ceremony=D1WebAuthnCeremony.objects.select_for_update().filter(owner_id=user.pk).first()
            _require(attempt is not None and attempt.state==attempt.State.PENDING
                and attempt.operation_id==operation and attempt.journal_anchor==journal.pk
                and attempt.auth_version==profile.auth_token_version and attempt.origin==self._origin
                and secrets.compare_digest(attempt.session_digest,digest)
                and attempt.issuer_key_id==self._issuer and attempt.ceremony_id is None
                and ceremony is not None and ceremony.ceremony_id==opts.ceremony_id
                and ceremony.purpose=="assert" and ceremony.profile_anchor==profile.pk
                and ceremony.origin==self._origin and ceremony.expires_at>_now()
                and secrets.compare_digest(ceremony.session_digest,digest))
            attempt.ceremony_id=opts.ceremony_id
            attempt.save(update_fields=["ceremony_id"])
            return True

        _require(_run(token,self._origin,bind_exact_ceremony) is True)
        return operation,opts

    def finish(self, token, operation, ceremony_id, assertion):
        """Return signed product setup evidence once; never authorize admission."""
        self._enabled()
        _require(_hex64(operation) and _hex64(ceremony_id))

        def after_native_assertion(user,profile,digest,credential,verified_ceremony):
            journal=self._policy(user,profile,credential)
            attempt=D1ProductReceiptAttempt.objects.select_for_update().filter(owner_id=user.pk).first()
            _require(attempt is not None and attempt.state==attempt.State.PENDING
                and attempt.journal_anchor==journal.pk and attempt.auth_version==profile.auth_token_version
                and attempt.origin==self._origin and attempt.operation_id==operation
                and attempt.ceremony_id==verified_ceremony==ceremony_id
                and secrets.compare_digest(attempt.session_digest,digest)
                and attempt.issuer_key_id==self._issuer and attempt.evidence_digest is None)
            issued=int(_now().timestamp())
            fields={"domain":DOMAIN,"purpose":"setup-evidence","owner":user.pk,
                "generation":profile.auth_token_version,"origin":self._origin,
                "operationId":operation,"credentialFingerprint":_credential_digest(credential),
                "issuerKeyId":self._issuer,"sessionCommitment":_session_commitment(digest),"issuedAt":issued,"expiresAt":issued+TTL_SECONDS,
                "proofVerified":True,"provisioningAuthorized":False,"admissionAuthorized":False}
            payload=_canonical(fields)
            signature=self._signing_key.sign(payload,ec.ECDSA(hashes.SHA256()))
            attempt.evidence_digest=hashlib.sha256(len(payload).to_bytes(4,"big")+payload+signature).hexdigest()
            attempt.state=attempt.State.ISSUED
            attempt.save(update_fields=["evidence_digest","state"])
            journal.state=journal.State.EVIDENCE_ISSUED
            journal.save(update_fields=["state","updated_at"])
            return ProductSetupEvidence(payload,signature)

        # Existing implementation checks a real cryptographic assertion,
        # matching session, challenge, credential and counter before callback.
        # A failed assertion cannot reach the product signing operation.
        return _finish(token,ceremony_id,self._origin,"assert",None,assertion,
                       after_verified=after_native_assertion)


def verify_setup_evidence(*, payload, signature, trusted_public_key,
                          expected_owner, expected_generation, expected_origin,
                          expected_operation, expected_credential, expected_session_commitment, now):
    """Verify evidence against trusted expectations; never return a grant."""
    try:
        _require(type(payload) is bytes and 0<len(payload)<=4096
                 and type(signature) is bytes and 0<len(signature)<=80
                 and type(expected_owner) is int and expected_owner>0
                 and type(expected_generation) is int and expected_generation>=0
                 and _hex64(expected_operation) and _hex64(expected_credential)
                 and _hex64(expected_session_commitment)
                 and type(now) in (int,float))
        issuer=_key_id(trusted_public_key)
        trusted_public_key.verify(signature,payload,ec.ECDSA(hashes.SHA256()))
        fields=json.loads(payload.decode("ascii"))
        _require(type(fields) is dict and _canonical(fields)==payload
            and set(fields)=={"domain","purpose","owner","generation","origin","operationId",
            "credentialFingerprint","issuerKeyId","sessionCommitment","issuedAt","expiresAt","proofVerified",
            "provisioningAuthorized","admissionAuthorized"}
            and fields["domain"]==DOMAIN and fields["purpose"]=="setup-evidence"
            and type(fields["owner"]) is int and type(fields["generation"]) is int
            and fields["owner"]==expected_owner and fields["generation"]==expected_generation
            and fields["origin"]==expected_origin and fields["operationId"]==expected_operation
            and fields["credentialFingerprint"]==expected_credential and fields["issuerKeyId"]==issuer
            and fields["sessionCommitment"]==expected_session_commitment
            and type(fields["issuedAt"]) is int and type(fields["expiresAt"]) is int
            and fields["expiresAt"]==fields["issuedAt"]+TTL_SECONDS
            and fields["issuedAt"]<=now<fields["expiresAt"]
            and fields["proofVerified"] is True and fields["provisioningAuthorized"] is False
            and fields["admissionAuthorized"] is False)
        return MappingProxyType(fields)
    except (WebAuthnRefused,InvalidSignature,ValueError,TypeError,UnicodeError):
        raise _refused() from None
