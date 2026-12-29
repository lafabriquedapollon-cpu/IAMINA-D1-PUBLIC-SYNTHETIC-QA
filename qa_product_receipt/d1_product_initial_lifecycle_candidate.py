"""IAMINA Dev product initial-vault lifecycle candidate, internal only.

Policy: a genuinely new native account with a verified own credential may
reserve a single initial setup. Existing or previously reserved vaults are
never automatically recreated or reset. This module issues no runtime grant,
does not open a vault, and does not accept JSON/proof receipts as authority.

The concrete native authority and transactional repository must be supplied by
the maintained product backend; no qualification service or caller-provided
identity is a valid implementation. This source is not mounted.
"""
from dataclasses import dataclass
from enum import Enum
from typing import Protocol, ContextManager

class Refused(Exception):
    pass

class State(str, Enum):
    PENDING = "pending"
    RESERVED = "reserved"
    SEALED = "sealed"
    RECOVERY_REQUIRED = "recovery_required"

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
    """One owner row under the product transaction and existing locks."""
    journal: Journal
    genuinely_new: bool
    ever_had_vault: bool
    def compare_and_set(self, expected: Journal, replacement: Journal) -> bool: ...

class ProductRepository(Protocol):
    def lock_owner(self, context: NativeContext) -> ContextManager[LockedOwner]: ...

class NativeProductAuthority(Protocol):
    """Server-side dependency; must not use caller-supplied claims as context.
    Every context manager MUST hold the verified native transaction open until
    its nested repository change commits; no prior proof receipt is accepted."""
    def independently_verify_initial_assertion(self, native_session, ceremony, assertion) -> ContextManager[Binding]: ...
    def independently_verify_durable_completion(self, native_session, reservation, completion) -> ContextManager[Binding]: ...
    def independently_verify_recovery_requirement(self, native_session, reservation) -> ContextManager[Binding]: ...

def _valid_hex(value):
    return isinstance(value,str) and len(value)==64 and all(c in "0123456789abcdef" for c in value)

def _require(valid):
    if not valid:
        raise Refused("D1_PRODUCT_INITIAL_SETUP_REFUSED")

def _binding_valid(binding):
    if not isinstance(binding,Binding) or not isinstance(binding.context,NativeContext):
        return False
    c=binding.context
    return (type(c.owner) is int and c.owner>0 and type(c.profile) is int and c.profile>0
            and type(c.generation) is int and c.generation>=0
            and _valid_hex(c.session_commitment) and _valid_hex(c.credential_fingerprint)
            and isinstance(c.origin,str) and c.origin.startswith("https://")
            and _valid_hex(binding.ceremony) and _valid_hex(binding.assertion_commitment))

class ProductInitialVaultLifecycle:
    """No grant output: successful operations return state only.

    All callers must be official product controllers. The concrete repository
    must atomically lock and compare the native birth/journal/inventory rows,
    protect history from deletion/reset across processes, and consume the
    independently verified ceremony in the same transaction as reservation.
    A generic mock or client-reported storage success cannot implement it.
    """
    def __init__(self, native_authority: NativeProductAuthority, repository: ProductRepository):
        self._authority=native_authority
        self._repository=repository

    def reserve(self, native_session, ceremony, assertion):
        # The native context manager holds the verified ceremony and shared DB
        # transaction until the guarded repository change exits successfully.
        with self._authority.independently_verify_initial_assertion(native_session,ceremony,assertion) as binding:
            _require(_binding_valid(binding) and binding.ceremony==ceremony)
            with self._repository.lock_owner(binding.context) as row:
                previous=row.journal
                _require(row.genuinely_new is True and row.ever_had_vault is False
                         and previous==Journal(State.PENDING))
                _require(row.compare_and_set(previous,Journal(State.RESERVED,binding)) is True)
        return State.RESERVED

    def complete(self,native_session,reservation,completion):
        # The native context manager holds the verified ceremony and shared DB
        # transaction until the guarded repository change exits successfully.
        with self._authority.independently_verify_durable_completion(native_session,reservation,completion) as binding:
            _require(_binding_valid(binding))
            with self._repository.lock_owner(binding.context) as row:
                previous=row.journal
                _require(previous==Journal(State.RESERVED,binding)
                         and row.ever_had_vault is False)
                _require(row.compare_and_set(previous,Journal(State.SEALED,binding)) is True)
        return State.SEALED

    def require_recovery(self,native_session,reservation):
        # The native context manager holds the verified ceremony and shared DB
        # transaction until the guarded repository change exits successfully.
        with self._authority.independently_verify_recovery_requirement(native_session,reservation) as binding:
            _require(_binding_valid(binding))
            with self._repository.lock_owner(binding.context) as row:
                previous=row.journal
                _require(previous==Journal(State.RESERVED,binding))
                _require(row.compare_and_set(previous,Journal(State.RECOVERY_REQUIRED,binding)) is True)
        return State.RECOVERY_REQUIRED

# Deliberately no reset/recreate/unseal/admission operations.
