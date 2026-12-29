# D1 product encrypted record storage unit (QA candidate)

This is a separate candidate from the historical synthetic qualification vault.
It uses browser-native WebCrypto AES-GCM (256-bit non-extractable key, 96-bit
random IV, 128-bit authentication tag), owner-and-record-specific additional
authenticated data, and IndexedDB atomic record transactions. The immutable
storage format contains only owner/record metadata, version, IV and ciphertext.
There is no key generation/export or persistence API in the candidate module.

The trusted future application composition supplies a session provider whose
identity, generation and key recovery are independently verified. The storage
port checks the current binding before/after asynchronous work and refuses and
locks on stale identity. The API accepts only bounded byte arrays and exact
record identifiers. It neither authenticates a user nor grants admission;
the existing D1RuntimeAdmission and durable global authority/fence remain
mandatory. No UI may instantiate the port from user-controlled identity/key
values. No historical qualification ticket is accepted or interpreted.

The Chrome test uses only dummy records, non-extractable keys created in the
isolated test page, two fictional owner IDs and an ephemeral browser context.
It proves a real IndexedDB write/read, ciphertext-only persistence, DB-connection
closure/reopening with the same test key, A/B/A isolation, wrong-key refusal,
stale binding refusal and fresh IV. It does NOT prove a physical passkey or
browser-process restart recovery, product key issuance, global cross-tab fencing,
migration, or integrated D1/D12. The product key provider and signed durable
provisioning authority remain separate, unimplemented contracts. No real patient
or existing application storage is touched.
