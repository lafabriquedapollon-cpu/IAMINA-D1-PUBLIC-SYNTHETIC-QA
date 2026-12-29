"""IAMINA Dev local-first initial-vault lifecycle, internal candidate.

An independently verified native product ceremony may consume exactly one
initial-setup authorization for a genuinely new owner. The durable SERVER
journal attests only this consumption, never a browser's local storage.
There is no automatic reset, recreation, reissue, or completion claim.

Not mounted: the concrete product native controller and durable repository
must follow the existing product identity policy. Qualification endpoints
and caller assertions about local storage are not product authorities.
"""
from dataclasses import dataclass
from enum import Enum
from typing import ContextManager, Protocol


class Refused(Exception):
    pass


class State(str, Enum):
    PENDING = "pending"
    INITIAL_CONSUMED = "initial_consumed"


@dataclass(frozen=True)
class NativeContext:
    owner: int
    profile: int
    generation: int
    session_commitment: str
    credential_fingerprint: str
    origin: str


@dataclass(frozen=True)
class Binding:
    context: NativeContext
    ceremony: str
    assertion_commitment: str


@dataclass(frozen=True)
class Journal:
    state: State
    binding: Binding | None = None


class LockedOwner(Protocol):
    journal: Journal
    genuinely_new: bool
    ever_had_vault: bool

    def compare_and_set(self, expected: Journal, replacement: Journal) -> bool: ...


class ProductRepository(Protocol):
    def lock_owner(self, context: NativeContext) -> ContextManager[LockedOwner]: ...


class NativeProductAuthority(Protocol):
    """Hold the official native transaction and consume its distinct product
    ceremony before returning a committed authorization. No client storage
    claim or existing proof-only endpoint may supply this context."""
    def independently_verify_initial_assertion(
        self, native_session, ceremony, assertion
    ) -> ContextManager[Binding]: ...


def _valid_hex(value):
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _require(valid):
    if not valid:
        raise Refused("D1_PRODUCT_INITIAL_SETUP_REFUSED")


def _binding_valid(binding):
    if not isinstance(binding, Binding) or not isinstance(binding.context, NativeContext):
        return False
    c = binding.context
    return (type(c.owner) is int and c.owner > 0
            and type(c.profile) is int and c.profile > 0
            and type(c.generation) is int and c.generation >= 0
            and _valid_hex(c.session_commitment)
            and _valid_hex(c.credential_fingerprint)
            and isinstance(c.origin, str) and c.origin.startswith("https://")
            and _valid_hex(binding.ceremony)
            and _valid_hex(binding.assertion_commitment))


class ProductInitialVaultLifecycle:
    """One irreversible native consumption. Local creation is a separate
    product action; absence, interruption or loss is explicitly recovery-only.
    No server sealed marker, no storage-proof endpoint, no reset."""

    def __init__(self, native_authority: NativeProductAuthority, repository: ProductRepository):
        self._authority = native_authority
        self._repository = repository

    def consume_initial(self, native_session, ceremony, assertion):
        with self._authority.independently_verify_initial_assertion(
                native_session, ceremony, assertion) as binding:
            _require(_binding_valid(binding) and binding.ceremony == ceremony)
            with self._repository.lock_owner(binding.context) as row:
                previous = row.journal
                _require(row.genuinely_new is True
                         and row.ever_had_vault is False
                         and previous == Journal(State.PENDING))
                _require(row.compare_and_set(
                    previous, Journal(State.INITIAL_CONSUMED, binding)) is True)
        return State.INITIAL_CONSUMED

# There is intentionally no completion, storage attestation or reset function.
# Independent qualification observes local persistence via real app E2E.
