# IAMINA D1 — product vault setup candidate
Source baseline: IAMINA_MVP f1cb1b6ca5dbd2d2a3270a4e3f49b62ad27c4fdd.
This candidate adds the frontend orchestration seam only. It is NOT a complete
provisioning service, a grant, or a D1/D12 pass.

## Composition
- The normal authenticated application invokes an explicit setup action.
- AuthService supplies the current verified native account and generation.
- The official product provisioning port independently authenticates identity,
  verifies current session and user consent, and owns durable state creation.
- The coordinator requires the existing PRF-mode AppLockService. It never calls
  legacy configure, installs credentials, opens databases or issues leases.
- A returned completion status only prompts the existing AppLock to reinitialize.
  The status `admissionCheckRequired` is UI control flow, not proof of owner
  binding and not authorization. D1RuntimeAdmission and the existing durable
  runtime backend must still verify independently before any protected use.
- A missing port, mismatch, stale state, failed operation or cancellation
  refuses/blocks. Cancellation here is only local UI invalidation; server
  operations must themselves enforce authenticated lifecycle and atomicity.

## Server contract remaining
The existing official native WebAuthn and session endpoints explicitly verify
possession only, with admissionAuthorized:false. QualificationAuthority is marked
qualification only, not a product issuer. No existing production endpoint issues
the durable vault provisioning decision. A new official service must not reuse
qualification signing identities, tickets, grants, or flags.

Product security review must define issuance and recovery policies, trusted signing
identity/key lifecycle, owner and credential binding with validated native
authentication, transactional durable commit and independent audit evidence, and
ordinary user consent. The client cannot create any authority, and a success
indicator from a proof-only endpoint cannot satisfy the product port. Any external
route, issued credential or actual durable vault integration is intentionally absent
from this candidate. No patient, production credentials, or production deployment.

## Qualification
The included seven Flutter tests exercise coordinator UI states only: unauthenticated,
missing port, legacy mode, unconfigured lock despite completion, configured state
still requires admission, stale identity, and cancellation. Doubles never open a
vault or construct an admission/session. These are not D1 functional proof.
Actual product positive acceptance needs an official server service and the existing
durable AppLock/runtime composition, then a normal A/B/return-A, close/reopen and
retire read scenario on the same exact Dev candidate. D12 G0 remains dependent.
