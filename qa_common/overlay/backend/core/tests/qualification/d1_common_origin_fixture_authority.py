"""Independent synthetic QA inventory and authority, never mounted.

The explicit fixture inventory authorizes the QA experiment only. Its receipt
and key are not trusted by any product, old lab, or admission code.
"""
import base64
import hashlib
import json
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from django.db import connection, transaction

from core.d1_provision_authority import _qualification
from core.d1_webauthn_identity import _run
from core.d1_prf_authority_candidate import (
    TABLE, OWNERS, VerifiedContext, _QualificationOperations, require,
)
from core.models import D1AccountBirth, D1ProvisionOperation, D1WebAuthnCredential
from core.tests.d1_native_receipt_independent import verify as verify_native
from core.tests.qualification.d1_common_origin_subject import (
    COMMON_ORIGIN, verified_native_subject, native_credential_spki,
)

# New QA evidence domain only; no product verifier or external endpoint.
_TERMINAL_DOMAIN = "IAMINA-D1-COMMON-FIXTURE-TERMINAL-QUALIFICATION-V1"
_PRE_DOMAIN = "IAMINA-D1-COMMON-FIXTURE-PRE-OBSERVATION-ONLY-V1"

@dataclass(frozen=True)
class Fixture:
    user: object
    token: str
    context: VerifiedContext
    native_receipt: str
    native_signature: bytes
    native_public_key: object

def _verified(fixture):
    _qualification(COMMON_ORIGIN)
    subject = verified_native_subject(fixture.user, fixture.token)
    require(type(fixture.context) is VerifiedContext and
            fixture.context.owner == subject.owner and
            fixture.context.binding == subject.binding)
    fixture.context.fields(COMMON_ORIGIN)
    public = fixture.native_public_key
    require(isinstance(public, ec.EllipticCurvePublicKey) and
            isinstance(public.curve, ec.SECP256R1))
    fields = json.loads(fixture.native_receipt)
    require(type(fields) is list and len(fields) == 13)
    def check(user, profile, digest):
        row = D1ProvisionOperation.objects.get(
            owner_id=subject.owner, operation_id=fields[8])
        credential = D1WebAuthnCredential.objects.get(owner_id=subject.owner)
        require(user.pk == subject.owner and row.profile_anchor == profile.pk and
                row.origin == COMMON_ORIGIN and row.session_digest == digest and
                row.redeemed is True and not credential.held)
        raw, spki = bytes(credential.credential_id), native_credential_spki(credential)
        binding_digest = hashlib.sha256(len(raw).to_bytes(4,"big")+raw+spki).hexdigest()
        require(binding_digest == subject.credential_digest)
        native_ticket = json.loads(row.ticket)
        verify_native({
            "receipt": fixture.native_receipt,
            "signature": fixture.native_signature.hex(),
            "spki": base64.b64encode(public.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo)).decode("ascii"),
            "expected_prefix":[
              "IAMINA-D1-NATIVE-PROVISION-QUALIFICATION-REDEEMED-V2",
              row.owner_id,row.profile_anchor,row.origin,row.session_digest,
              row.credential_digest,binding_digest,row.birth_nonce,row.operation_id,
              hashlib.sha256(row.ticket.encode("ascii")).hexdigest(),
            ],
            "terminal_redeemed":row.redeemed,
            "ticket_proof_id":native_ticket[7],
            "ticket_issued":native_ticket[9],"ticket_expires":native_ticket[10],
        })
        return subject
    return _run(fixture.token, COMMON_ORIGIN, check)

class FreshFixtureAuthority(_QualificationOperations):
    """Private test process only. Fresh slots are explicit, never inferred.

    The two contexts are inputs from the isolated runner, not proof of runtime
    admission. This class cannot certify a product or a physical authenticator.
    """
    def __init__(self, fixture_users):
        _qualification(COMMON_ORIGIN)
        require(type(fixture_users) is tuple and len(fixture_users) == 2 and
                {u.pk for u in fixture_users} == OWNERS)
        # Declare both real native births independently before any credential
        # is enrolled. The browser can then qualify A and B sequentially.
        for user in fixture_users:
            birth=D1AccountBirth.objects.get(owner_id=user.pk)
            require(not birth.held and birth.origin==COMMON_ORIGIN and
                    not D1ProvisionOperation.objects.filter(owner_id=user.pk).exists() and
                    not D1WebAuthnCredential.objects.filter(owner_id=user.pk).exists())
        self._users = {u.pk:u for u in fixture_users}
        self._fixtures = {}
        self._origin = COMMON_ORIGIN
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._terminal_key = ec.generate_private_key(ec.SECP256R1())
        require(connection.get_autocommit() and not connection.in_atomic_block)
        with transaction.atomic(durable=True):
            with connection.cursor() as cur:
                cur.execute("SELECT to_regclass(%s)", [TABLE])
                require(cur.fetchone()[0] is None)
                cur.execute(f"""CREATE TABLE {TABLE} (
                    owner bigint PRIMARY KEY CHECK (owner IN (900001,900002)),
                    state text NOT NULL CHECK (state IN ('unbound','fresh','reserved','redeemed')),
                    binding text UNIQUE, ticket text, signature bytea,
                    CHECK ((state='unbound' AND binding IS NULL AND ticket IS NULL AND signature IS NULL)
                        OR (state='fresh' AND binding IS NOT NULL AND ticket IS NULL AND signature IS NULL)
                        OR (state IN ('reserved','redeemed') AND binding IS NOT NULL AND
                            ticket IS NOT NULL AND signature IS NOT NULL))
                )""")
                for owner in sorted(self._users):
                    cur.execute(f"INSERT INTO {TABLE}(owner,state) VALUES(%s,'unbound')",[owner])

    def attach_verified_native(self, fixture):
        """Attach a genuine native receipt once; never infer freshness from it."""
        _qualification(COMMON_ORIGIN)
        require(type(fixture) is Fixture and fixture.user.pk in self._users and
                fixture.user.pk not in self._fixtures)
        subject=_verified(fixture)
        require(subject.owner==fixture.user.pk)
        require(connection.get_autocommit() and not connection.in_atomic_block)
        with transaction.atomic(durable=True):
            with connection.cursor() as cur:
                cur.execute(f"""UPDATE {TABLE} SET state='fresh',binding=%s
                    WHERE owner=%s AND state='unbound' AND binding IS NULL AND
                    ticket IS NULL AND signature IS NULL""",[subject.binding,subject.owner])
                require(cur.rowcount==1)
        self._fixtures[subject.owner]=fixture

    def public_key(self):
        return self._key.public_key()

    def _context(self, ctx):
        _qualification(COMMON_ORIGIN)
        require(type(ctx) is VerifiedContext and ctx.owner in self._fixtures)
        fixture = self._fixtures[ctx.owner]
        subject = _verified(fixture)
        require(ctx == fixture.context and subject.binding == ctx.binding)
        return ctx.fields(COMMON_ORIGIN)

    def _pre_admission_evidence(self, *, ctx, operation, page, domain):
        """Observe the independent sealed commit, before AppLock or lease.

        This has no authority to establish PRF possession: the actual signed
        provisionAuthorized + inspectProvisioning browser sequence is required
        separately by the test composition. No product admission is issued.
        """
        from core.tests.qualification.d1_common_origin_host_terminal import observe_pre_admission
        self._context(ctx)
        require(self.status(ctx,operation)=="redeemed")
        observed=observe_pre_admission(page=page,expected_owner=ctx.owner,
                                       expected_operation=operation)
        require(self.status(ctx,operation)=="redeemed" and
                observed["bindingDigest"]==hashlib.sha256(ctx.binding.encode("utf-8")).hexdigest())
        evidence=json.dumps([domain,COMMON_ORIGIN,ctx.owner,ctx.epoch,
                             ctx.generation,
                             hashlib.sha256(self._fixtures[ctx.owner].token.encode("ascii")).hexdigest(),
                             D1WebAuthnCredential.objects.get(owner_id=ctx.owner).sign_count,
                             int(time.time()*1000),observed],
                            sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
        signature=self._terminal_key.sign(evidence,ec.ECDSA(hashes.SHA256()))
        self._terminal_key.public_key().verify(signature,evidence,ec.ECDSA(hashes.SHA256()))
        r,s=decode_dss_signature(signature)
        return evidence,r.to_bytes(32,"big")+s.to_bytes(32,"big")

    def inspect_pre_admission(self, *, ctx, operation, page):
        # Observation-only evidence can never be consumed by the AppLock port.
        return self._pre_admission_evidence(ctx=ctx,operation=operation,page=page,
                                          domain=_PRE_DOMAIN)

    def qualify_pre_admission(self, *, ctx, operation, page):
        """Only the actual host executes this inspection on the pinned build."""
        from playwright.sync_api import Page
        require(isinstance(page,Page))
        self._context(ctx)
        require(self.status(ctx,operation)=="redeemed")
        result=page.evaluate("""async operation=>{
          const gate=await import('/d1_common_origin_browser_gate.mjs');
          return await gate.performHostInspection(operation);
        }""",operation)
        require(result=="D1_REAL_PRF_INSPECTION_PASS")
        return self._pre_admission_evidence(ctx=ctx,operation=operation,page=page,
            domain="IAMINA-D1-COMMON-FIXTURE-PRE-QUALIFICATION-V1")

    def terminal_public_key(self):
        return self._terminal_key.public_key()

    def inspect_terminal(self, *, ctx, operation, page):
        """Independent test host only: no browser-provided success flag.

        This method does not establish encrypted plaintext recovery or PRF
        possession; the real runtime test must already have read and retired
        its lease before the host invokes this observation.
        """
        from core.tests.qualification.d1_common_origin_host_terminal import observe_after_reopen
        self._context(ctx)
        require(self.status(ctx,operation)=="redeemed")
        reopened, observed = observe_after_reopen(
            page=page,expected_owner=ctx.owner,expected_operation=operation)
        try:
            require(self.status(ctx,operation)=="redeemed" and
                    observed["bindingDigest"]==hashlib.sha256(ctx.binding.encode("utf-8")).hexdigest() and
                    observed["epoch"]==ctx.epoch and observed["generation"]==ctx.generation and
                    observed["retired"] is True)
            # This counts only as a durable encrypted record observation.
            # No clinical/product grant, and no common admission success marker.
            evidence = json.dumps([_TERMINAL_DOMAIN,COMMON_ORIGIN,observed],
                                  sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
            signature = self._terminal_key.sign(evidence,ec.ECDSA(hashes.SHA256()))
            self._terminal_key.public_key().verify(signature,evidence,ec.ECDSA(hashes.SHA256()))
            return reopened, "D1_QA_DURABLE_ENCRYPTED_OBSERVATION_ONLY"
        except Exception:
            reopened.close()
            raise
