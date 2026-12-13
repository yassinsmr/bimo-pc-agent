# Authenticity spike — claim limits (council 204 condition 4)

MECHANISM-PROVEN / DEVICE-UNPROVEN. A green CI run proves these Windows
mechanisms work on a runner. It is never arrival evidence; T1–T5 on
the Legion remain the arrival gate (council 204 condition 5).

## What the identity check actually proves

- **PID + token SID** (from `GetNamedPipeClientProcessId` and pipe
  impersonation) distinguish a *process* and a *user*. They are not
  code identity: any process running as the same user presents the
  same SID.
- **Image-path authorization** adds *installed-location* identity:
  the caller must be the binary at the expected installed path. It
  refuses a copied binary elsewhere (matrix, cycle 390). The image is
  queried under the caller's own impersonated token (the virtual
  service account cannot OpenProcess an elevated client — CircleCI
  pipeline 3, 2026-12-13); the WMI fallback runs only after
  `RevertToSelf`, as the service account, never under impersonation
  (council 206 condition 3), and the revert itself is verified by
  thread identity, not by return value alone. Source and creation
  stamp are recorded per attempt and asserted externally from the
  raw `result.json` (206 condition 1); an accept requires a live
  non-empty creation stamp (206-3). An image the OS will not expose
  is refused fail-closed (`unauthorized-caller-image-unknown`),
  never accepted; that branch is exercised live by a forced
  fault-injection cell (`cell-unknown-image`, source `forced-cell`,
  real image recorded alongside), counted independently of the
  copied-image cell (206 condition 2). The forced cell proves the
  decision branch, not a natural query failure. It does **not** distinguish
  code injected into the legitimate process, a replaced binary at
  the same path, or a debugger-attached caller. Signer/hash binding
  and session binding are unproven and belong to the arrival design.
- **PID-reuse binding**: an identity record is the same process only
  if PID + creation stamp + SID all match. The refusal logic is
  exercised with a fabricated later creation stamp (the OS does not
  reuse a PID on demand); the live creation stamp is recorded when
  exposed. Labelled logic proof, not an OS-event proof.
- **Pipe squatting**: first-instance creation
  (`FILE_FLAG_FIRST_PIPE_INSTANCE`) makes the service refuse by name
  if the pipe name was grabbed first, instead of silently sharing it.
  Remote clients are rejected (`PIPE_REJECT_REMOTE_CLIENTS`).

## Seal binding and signer/verifier separation

- Every journal record binds, inside the HMAC: record type,
  provenance (`service:<identity>`), `shadow=true`,
  `consumable=false`, a 128-bit nonce, a monotonic sequence number,
  the previous record's seal, and a digest of the caller attempts.
  Mutating any bound field refuses verification (tamper matrix).
- The pipe protocol has no sealing verb: a caller asking to seal an
  arbitrary payload is refused by name (`seal-oracle-refused`). The
  service seals only records it constructed itself.
- The HMAC key is DPAPI-sealed under the virtual service account's
  scope and exists only inside that account. HMAC is symmetric: any
  verifier holding the key could forge. So verification is
  service-mediated by design; an external reader gets the summary,
  not independent seal verification. If arrival needs third-party
  verification, that is an asymmetric-signature decision for the
  arrival council, not a spike claim.

## Declared out of scope

- **Admin / take-ownership / SYSTEM**: out of scope by declaration
  (arrival package fence §10). An elevated token writing despite the
  journal ACL is recorded honestly in the summary, not hidden. The
  boundary claim is non-elevated same-user and other-user callers.
- Shadow approvals are never consumable as Yassin's approval;
  `shadow=true|consumable=false` is bound into every seal so a shadow
  record cannot be replayed as a production record.
- Execution remains DISABLED; the shadow caller stays frozen.
