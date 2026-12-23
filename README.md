# `@absolutejs/secure-transfer`

Provider-neutral encrypted large-object transfer for AbsoluteJS. It splits a
known-length source into bounded, independently authenticated records, writes
only ciphertext to an untrusted store, and downloads into a transactional sink.

```ts
const transfer = createSecureTransferClient({
  cryptoProvider,
  store,
  revocations,
  access: {
    actor: { tenantId, identityId, deviceId, enrollmentRevision },
    authorize: verifyCurrentMembershipAndPermission,
    verifyStopped: verifyWorkerExitAndObjectOwnership,
    protector: descriptorProtector,
    store: attachmentStore,
  },
  policy: {
    maximumAttachmentBytes: 1024 ** 4,
    maximumDescriptorBytes: 16 * 1024,
    maximumFutureSkewMs: 300_000,
    maximumMetadataBytes: 4 * 1024,
    maximumRecordPlaintextBytes: 1024 * 1024,
    maximumRecords: 1_048_576,
    maximumTtlMs: 7 * 24 * 60 * 60 * 1000,
  },
});

const descriptor = await transfer.upload({
  attachmentId: crypto.randomUUID(),
  body: file.stream(),
  byteLength: file.size,
  contentType: file.type,
  conversationId,
  expiresAt: Date.now() + 86_400_000,
  fileName: file.name,
  senderDeviceId,
});

await messaging.send({
  conversationId,
  id: crypto.randomUUID(),
  plaintext: encodeSecureTransferDescriptor(descriptor),
  purpose: "secure-transfer.descriptor",
  ttlMs: 86_400_000,
});
```

## Authenticated byte ranges

`downloadRange()` authenticates every complete encrypted record covering the
requested interval, then passes only the selected plaintext bytes to a
transactional range sink. The range is `[start, endExclusive)` and must be
non-empty and within the descriptor's declared plaintext size.

```ts
await transfer.downloadRange(
  descriptor,
  { start: 1_048_576, endExclusive: 2_097_152 },
  rangeSink,
);
```

This proves the authenticity and position of the requested records against the
descriptor. It intentionally does not fetch or prove the current availability
of records outside the range.

## Honest revocation

Configure a trusted `SecureTransferRevocationStore`, then create the durable
tombstone before attempting ciphertext cleanup:

```ts
const { revocation, ciphertextRemoved } = await transfer.revoke({
  descriptor,
  reason: "member-removed",
  revokerDeviceId,
});

await messaging.send({
  conversationId,
  id: crypto.randomUUID(),
  plaintext: encodeSecureTransferRevocation(revocation),
  purpose: "secure-transfer.revocation",
  ttlMs,
});
```

Recipients must authenticate the E2EE sender, authorize that device to revoke
the attachment, strictly decode the notice, and only then call
`applyRevocation()`. The notice is bound to the exact descriptor by a SHA-256
hash. Downloads consult trusted policy state before and throughout retrieval and
fail closed when that store errors. Keep tombstones at least through the
descriptor expiry; `ciphertextRemoved: false` means cleanup must be retried even
though cooperating clients already block the transfer.

Revocation is not retroactive cryptographic erasure. A bearer capability,
ciphertext, or plaintext already copied by a recipient cannot be recalled.
After an MLS member removal, use a fresh capability for replacement content and
deliver its descriptor only in the new epoch; removal protects future epoch
traffic, not secrets the former member already received. This follows the epoch
and member-removal model in [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html).
Where a deployment uses cryptographic erase for storage cleanup, follow the key
sanitization program in
[NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final); that still
does not sanitize independently held recipient copies.

## Post-membership capability replacement

An MLS removal changes who receives future epoch secrets, but it does not change
an attachment capability already delivered in an earlier epoch. For retained
attachments that a removed device must no longer fetch, upload a new encrypted
copy with a fresh capability and send the replacement only in the new epoch:

```ts
const membership = await messaging.removeMembers({
  conversationId,
  deviceIds: [removedDeviceId],
  ttlMs,
});

const replacement = await transfer.prepareReplacement({
  previousDescriptor,
  reason: "membership-change",
  replacement: {
    ...replacementMetadata,
    body: reopenPlaintextSource(),
    senderDeviceId,
  },
  securityEpoch: membership.epoch,
});

await messaging.send({
  conversationId,
  expectedSecurityEpoch: membership.epoch,
  id: crypto.randomUUID(),
  plaintext: encodeSecureTransferReplacement(replacement),
  purpose: "secure-transfer.replacement",
  ttlMs,
});

await transfer.activateReplacement({
  authenticatedContext: {
    conversationId,
    purpose: "secure-transfer.replacement",
    securityEpoch: membership.epoch,
    senderId: senderDeviceId,
  },
  previousDescriptor,
  removeSupersededCiphertext: true,
  replacement,
});
```

The secure-messaging send persists advanced MLS state and its retryable outbox
entry before returning, even when delivery is queued. Only then should the
sender activate supersession and remove old ciphertext. A recipient strictly
decodes the same payload and passes the message's authenticated context to
`activateReplacement()`. Activation verifies the old descriptor hash, fresh
transfer ID and capability, attachment, conversation, sender, purpose, and exact
epoch. The shared ledger installs the protected descriptor, advances its revision and revokes its predecessor in one transaction. Retrying the exact current activation returns the existing result. Competing or stale activations fail. Keep checking current membership while preparing new content. A removed member must immediately lose access. Remaining authorized members can read the prior revision until activation.

Use `recoverAttachment(conversationId, attachmentId)` to read the current authorized revision after restart. Schedule `drainCleanup(limit)` on a trusted worker to retry pending idempotent deletion. It reports pending work within the examined batch. Storage failures never restore access. Sweep abandoned uploads separately.

## Resumable uploads

Configure the resumable adapter with a protected receipt store, a protector, a lease duration, a streaming SHA-256 factory and a trusted immutable version check. In Bun, use `createSha256: () => new Bun.CryptoHasher("sha256")`. Browser hosts must supply a compatible incremental hasher. The verifySource callback checks the verified actor and exact source version, digest, size and attachment against authoritative storage. Provide the lowercase SHA-256 hex digest before beginning.

```ts
const source = (offset: number) => file.slice(offset).stream();
const binding = { sourceVersion, sourceSha256, source };
const { receiptId } = await transfer.beginResumableUpload({
  attachmentId,
  byteLength: file.size,
  conversationId,
  expiresAt,
  fileName: file.name,
  senderDeviceId,
  ...binding,
});
const descriptor = await transfer.resumeUpload({ receiptId, ...binding });
```

The source must be repeatable. Beginning reads it once. Completing verifies the full source again and compares every stored record using bounded memory. Completed receipts stay protected until expiry. An authorized retry can recover the original result without another source read. If the completion response was lost, wait for the previous lease to expire before retrying. Never resume under a different enrollment or source version.

Receipts contain the transfer's bearer decryption capability. Core passes only
protected opaque bytes to receipt storage and binds protection to `receiptId`.
Use an authenticated protector backed by a key that is separate from object
storage credentials. Never implement the protector as plaintext or reversible
encoding.

Receipt stores must implement atomic lease acquisition and compare-and-swap
updates. Core checkpoints `phase: "sealing"` before invoking record encryption.
If a crash occurs after ciphertext storage, resume authenticates that ciphertext
against the source before advancing. If encryption might have happened but no
ciphertext is durable, `SecureTransferResumeUnsafeError` requires a new transfer
and capability rather than risking nonce reuse.
Receipt adapters should implement
`SecureTransferProtectedReceiptLifecycleStore`; run `sweepExpiredReceipts()`
with its returned cursor until `truncated` is false.

The descriptor contains the decryption capability and sensitive metadata. It is
plaintext until the caller protects it with `@absolutejs/secure-messaging` or an
E2EE envelope. Never place it in object metadata, logs, URLs, push payloads, or a
normal chat message.

## Health checks

`@absolutejs/secure-transfer/health` gives `@absolutejs/health` described checks, all for the team.

```ts
import { createHealthChecker } from "@absolutejs/health";
import { createSecureTransferHealthChecks } from "@absolutejs/secure-transfer/health";

const checker = createHealthChecker({
  checks: createSecureTransferHealthChecks({ sweepEveryMs: 3_600_000 }),
});
```

Nothing to wire: `createSecureTransferClient` records each call to the ciphertext store, the crypto provider, the revocation store and the resumable-receipt store, and how each download went. The process that runs expiry sweeps wraps its lifecycle store with `watchSecureTransferSweeps` and passes `sweepEveryMs`. Messages name calls and outcome kinds only, never a transfer, attachment, conversation, file name or content.

| Check                  | Fails or warns when                                                                                                                                                                      |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `transfer_store`       | The ciphertext store fails. 3 in a row, or half of 5 or more, fails; refused credentials fail at once.                                                                                   |
| `transfer_crypto`      | The crypto provider fails to create keys or seal records. A record that won't open counts against downloads instead.                                                                     |
| `transfer_revocations` | The revocation store fails. Downloads fail closed without it.                                                                                                                            |
| `transfer_receipts`    | The resumable-receipt store or protector fails, so uploads can't resume.                                                                                                                 |
| `transfer_downloads`   | Downloads keep failing: missing or tampered records, or descriptors that don't match. Expired and revoked attachments don't count. Warns only, since descriptors come from other people. |
| `transfer_sweeps`      | With `sweepEveryMs`: sweeps fail, or none has finished in twice the interval (expired ciphertext is kept).                                                                               |

Options: `windowMs` (15 min), `failAfter` (3), `graceMs` (2 min), `sweepEveryMs`, `exclude`, `describe` and `group`. `@absolutejs/health` is an optional peer.

Failures are classified through their causes, including the reasons inside an
`AggregateError`. The classifier reads:

- Postgres SQLSTATEs, including refused credentials (28P01, 28000);
- Redis error words (`NOAUTH`, `WRONGPASS`, `READONLY`, `OOM`, `LOADING`);
- S3 error names and `$metadata` status (`InvalidAccessKeyId` and
  `SignatureDoesNotMatch` are refused credentials, `AccessDenied` is permission,
  `NoSuchBucket` is configuration, `SlowDown` is busy);
- filesystem codes (`ENOSPC` is full, `EACCES` is permission, `EROFS` is
  read-only, `EMFILE` is busy).

An adapter can say a kind itself with `transferFailure(kind, message, { cause })`.
That, along with `watchTransferCalls`, the `recordTransfer*` recorders and
`transferFailureKind`, is exported from `@absolutejs/secure-transfer/health`.

## Security model

- Storage receives opaque transfer IDs, record indexes, ciphertext sizes, and
  expiry. It does not receive filenames, media types, conversation IDs, or keys.
- Every record is bound to the transfer, attachment, conversation, sender,
  position, total count, expected plaintext size, final-record marker, and expiry.
- Record creation is create-only. A collision must never overwrite ciphertext.
- Missing, reordered, substituted, duplicated, truncated, and extended records
  fail authentication or descriptor validation.
- Downloads target a staging sink. `commit()` occurs only after every record is
  authenticated; failure calls `abort()` so partial plaintext is not mistaken for
  a complete file.
- Range downloads preserve the same staging rule but authenticate only records
  intersecting the requested byte interval.
- Revocation stores are trusted authorization state and should use credentials
  and retention controls distinct from untrusted ciphertext storage.
- Upload failure makes a best-effort ciphertext cleanup. Production adapters
  should implement `SecureTransferLifecycleStore` and run bounded expiry sweeps
  repeatedly with the returned `cursor` until `truncated` is false so live
  records at the start of a listing cannot starve crash-orphan cleanup.

This framing is inspired by [RFC 8188](https://www.rfc-editor.org/rfc/rfc8188.html),
especially its authenticated record sequence, truncation handling, and unique
per-record nonce requirements. It is not the RFC 8188 HTTP wire format.
The resumable state machine follows
[RFC 5116 section 3.1](https://www.rfc-editor.org/rfc/rfc5116.html#section-3.1),
which calls for durable nonce checkpointing before encryption proceeds.

File names and media types are untrusted display hints. Applications must enforce
allowlists, size limits, safe download dispositions, and client-side inspection
after decryption. Server-side malware scanning cannot inspect end-to-end encrypted
ciphertext without deliberately changing the confidentiality boundary.

## Migration to 0.5

Stop every 0.4 writer and cleanup worker before the cutover. Older workers cannot see the new claims. Back up the ledger, protected receipts and objects. Keep stable tenant-specific storage namespaces and reserve IDs permanently. Apply SECURE_TRANSFER_LEDGER_MIGRATION. Custom stores must support transactional delete, ordered prefix list with an exclusive cursor, and pending with an exclusive cursor. Serialize all operations per tenant.

Run initializeTransferCapacity once per tenant from a trusted administrative process. Even a new tenant needs explicit initialization. This example assumes a verified empty namespace.

```ts
await initializeTransferCapacity(attachmentStore, {
  tenantId,
  reviewer,
  evidence,
  inventoryComplete: true,
  writersStopped: true,
  inventory: [],
  policy: {
    tenant: { bytes: 10737418240, records: 20000, uploads: 20 },
    user: { bytes: 1073741824, records: 2000, uploads: 3 },
    inactivityMs: 3600000,
    cleanupLeaseMs: 300000,
  },
});
```

For an existing tenant, match the physical inventory against every historical transfer ID reservation in the tenant ledger. The reservation key is the lowercase SHA-256 digest of the UTF-8 JSON array [storeId, transferId]. Its payload is the descriptor hash. Reconcile each entry independently with protected descriptors, verified ownership and deletion history. Supply inventory entries with item (TransferCleanup), owner (verified identityId), records, recordCeiling in bytes and state. Include every historical reservation. Use active for current heads, retiring for verified revoked objects awaiting deletion, absent only for confirmed removals, and quarantine for unverified objects. Charge quarantine to a reviewed custodian with a conservative size bound. Unknown orphan objects need an independently assigned unique inventory hash. If identity or size cannot be established, keep the tenant offline. The initializer checks ledger coverage and cannot discover omitted objects in external storage. Quarantine prevents automatic access or deletion. Keep the original inventory and review evidence for manual reconciliation. Restart unfinished uploads under new IDs.

The stored tenant and per-identity limits apply together. The client reserves record count times the provider maximum ciphertext record size, including the final record. A replacement needs its own reservation while the original remains charged. The concurrent upload slot is returned at activation or confirmed cleanup. Budget separately for receipts, ledger history, metadata, object versions, replication and backend overhead. Use readTransferUsage and listTransferAllocations only behind administrative authorization. The latter returns an exclusive cursor for the next page.

Schedule drainCleanup regularly per tenant and object store, including while there are no new uploads. Each call scans a bounded page of allocations and attempts a bounded page of jobs. Counts describe that batch only. Resume or cancel staged work using the returned receiptId or cancelUpload(transferId, reason). Failed, canceled, expired or idle uploads stop accepting new record writes. An outstanding writer keeps the full reservation. On a retiring allocation, verifyStopped must independently verify that the exact writer and any deferred writes have stopped and every object under the exact transfer ID is safe to delete. Reject conflicting ownership. Require separate live permission for confirm-stopped, cleanup and cancel. Submit confirmUploadStopped with the exact allocation hash, writer token and audit evidence reference. Never use elapsed time as proof.

The cleanup lease permits another worker to retry an interrupted deletion after expiry. Size it above normal deletion latency. Custom removeTransfer implementations must be idempotent, operate on the exact immutable transfer prefix and confirm absence before resolving. Any uncertainty must reject. Keep old workers fenced and never reuse IDs. Raw adapter expiry sweeps cannot release ledger capacity. Use them only as supplementary maintenance with trusted cutoffs.

## Migration to 0.4

Pause writers and back up receipts, descriptors, tombstones and object storage. Use an isolated object namespace per tenant and a stable store ID. Keep IDs reserved permanently. Apply SECURE_TRANSFER_LEDGER_MIGRATION to PostgreSQL. Supply createPostgresAttachmentStore with a client whose transaction callback receives a parameterized query function returning rows on one connection. Require local-wal or synchronous-replica durability. For example, with Bun SQL use `transaction: (fn) => sql.begin((tx) => fn((query, params) => tx.unsafe(query, params)))`. Custom stores must serialize per tenant, roll back the full transaction on failure, and never evict state. Only isolated fixtures may opt into synthetic storage with synthetic true.

Bind the actor to a verified host session. On every authorize call verify the tenant, identity, current device enrollment, conversation membership, scope, action, sender and permission. Return `{ allowed: true, currentMember: true, securityEpoch }` from current authoritative state. Return undefined on denial. Independently authenticate revocation notices and replacement context before passing them to the client. Restrict adoption, cleanup, removal and rotation to authorized principals. Use protected descriptor storage with stable keys and authenticated binding to the supplied receipt ID. Keep the trusted revocation store available for earlier tombstones and cooperating recipients. Never infer delivery from a successful local activation.

Review each legacy descriptor against independent ownership, revocation, current revision and delivery history. Call adoptDescriptor with the descriptor and an audit reference only after verification. Quarantine unverifiable state. Receipt contract 2 rejects old receipts. Retire incomplete uploads and restart with fresh transfer IDs. Do not copy partial records into new uploads. Transactional sinks must keep staged bytes private, roll back on abort and enforce current access at their own external commit boundary.

## Scope

Version `0.2.0` provides upload, strict descriptor, receipt, and revocation
encoding, full and byte-range authenticated download, resumable crash recovery,
transactional sinks, honest future-fetch revocation, cleanup, and provider/store
contracts. Concrete local and S3/R2 storage adapters live in
[`secure-transfer-adapters`](https://github.com/absolutejs/secure-transfer-adapters).
Version `0.3.0` adds epoch-bound fresh-capability replacement and staged
supersession after MLS membership changes.

## License

Business Source License 1.1. Production use is free except offering it as a competing hosted encrypted file transfer or secure file sharing service (such as Tresorit Send, Proton Drive, or WeTransfer); see the Additional Use Grant in [LICENSE](./LICENSE). Converts to Apache 2.0 on December 9, 2030.
