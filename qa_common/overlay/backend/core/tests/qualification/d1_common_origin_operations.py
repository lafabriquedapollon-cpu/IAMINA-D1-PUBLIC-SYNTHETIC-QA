"""Non-mounted common-origin qualification wrapper.

Abstract proof gate intentionally not implemented here. Historical authority
wrappers and pins are unchanged; no new positive qualification is possible.
"""
from abc import abstractmethod
from cryptography.hazmat.primitives.asymmetric import ec

from core.d1_provision_authority import _qualification
from core.d1_prf_authority_candidate import (
    _QualificationOperations, VerifiedContext, require,
)
from core.tests.qualification.d1_common_origin_subject import (
    COMMON_ORIGIN, verified_native_subject,
)

class CommonOriginQualificationOperations(_QualificationOperations):
    """Requires a genuine same-origin proof gate from the actual QA harness."""
    def __init__(self, *, signing_key, native_user, native_token):
        _qualification(COMMON_ORIGIN)
        require(isinstance(signing_key,ec.EllipticCurvePrivateKey) and
                isinstance(signing_key.curve,ec.SECP256R1))
        self._key = signing_key
        self._origin = COMMON_ORIGIN
        self._user = native_user
        self._token = native_token
        self._subject = verified_native_subject(native_user,native_token)

    @abstractmethod
    def verified_current_context(self, ctx):
        """Obtain the verified current possession context from the real QA gate.

        No fixture flag, client assertion, or naked bearer is a substitute.
        This composition remains abstract until that gate is qualified.
        """
        return None

    def _context(self, ctx):
        _qualification(COMMON_ORIGIN)
        subject = verified_native_subject(self._user,self._token)
        require(subject == self._subject and type(ctx) is VerifiedContext)
        require(ctx.owner == subject.owner and ctx.binding == subject.binding)
        proof = self.verified_current_context(ctx)
        require(type(proof) is VerifiedContext and proof == ctx)
        return ctx.fields(COMMON_ORIGIN)

    def _locked(self, owner, work):
        _qualification(COMMON_ORIGIN)
        require(owner == self._subject.owner)
        return super()._locked(owner, work)
