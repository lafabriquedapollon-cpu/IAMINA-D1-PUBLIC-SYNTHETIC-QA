# Product setup-evidence receipt authority — candidate QA

This is a new independent server-side evidence domain, not a product admission
or a vault provisioning grant. No route is mounted. The issuer private key is
provided by the trusted server composition and must match its externally pinned
public-key identifier; the feature is disabled by default. Tests use an
ephemeral P-256 server signer and ephemeral synthetic authenticator keys only.

The service uses the existing native WebAuthn proof verifier (not an asserted
success boolean) and binds its exact ceremony to a distinct product attempt.
A fresh native account birth, current profile/origin/token generation, explicit
pending product journal, independently registered credential after the journal,
and absence of negative/qualification state are all independently required.
The issued receipt is canonical signed setup evidence with short expiry and
explicit provisioningAuthorized:false/admissionAuthorized:false; the receipt
verification routine needs the trusted issuer public key and trusted expected
owner/generation/origin/operation/credential/session-commitment binding. No client-issued grant,
legacy authority, qualification ticket, raw key, bearer or real data is exposed.

The product journal and receipt metadata have monotonic insert/update guards;
receipt creation and native verified assertion consumption share the existing
durable server transaction. The migration refuses rollback with nonempty
metadata. Account erasure/delete policy is not changed; protection against
arbitrary privileged database deletion needs separate product review.

The synthetic tests use genuine cryptographic signatures from the established
WebAuthn verifier test authenticator, not a mocked proof response. This is not
a physical passkey or PRF possession proof. The independent local PRF possession,
key recovery, durable encrypted store integration, global fence and full
D1RuntimeAdmission remain mandatory before a product vault can open. D12 remains
dependent on the same integrated candidate.
