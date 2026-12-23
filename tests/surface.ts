import {
  createSyntheticAttachmentStore,
  initializeTransferCapacity,
  type AttachmentStore,
  SECURE_TRANSFER_CONTRACT,
  createSecureTransferClient,
  decodeSecureTransferDescriptor,
  decodeSecureTransferReplacement,
  decodeSecureTransferRevocation,
  decodeSecureTransferUploadReceipt,
  encodeSecureTransferDescriptor,
  encodeSecureTransferReplacement,
  encodeSecureTransferRevocation,
  encodeSecureTransferUploadReceipt,
  SecureTransferResumeUnsafeError,
  type SecureTransferCryptoProvider,
  type SecureTransferProtectedReceiptStore,
  type SecureTransferReceiptProtector,
  type SecureTransferRevocationStore,
  type SecureTransferSink,
  type SecureTransferStore,
} from "../src";

export const cutover = {
  tenantId: "tenant",
  reviewer: "reviewer",
  evidence: "verified empty",
  writersStopped: true,
  inventoryComplete: true,
  inventory: [],
  policy: {
    tenant: { bytes: 50000, records: 5000, uploads: 100 },
    user: { bytes: 50000, records: 5000, uploads: 100 },
    cleanupLeaseMs: 50,
    inactivityMs: 400,
  },
} as const;
function fixtureStore(): AttachmentStore {
  const store = createSyntheticAttachmentStore();
  const ready = initializeTransferCapacity(store, {
    ...cutover,
    inventory: [],
  });
  return {
    durability: "synthetic",
    async transaction(tenant, fn) {
      await ready;
      return store.transaction(tenant, fn);
    },
  };
}
export const createSurface = (
  useDefaultIdFactories = false,
  ledger = fixtureStore(),
  enrollmentRevision = 1,
  identityId = "alice",
) => {
  let currentTime = 1_000;
  let capabilityId = 41;
  let transferId = 0;
  let failPutRecordIndex: number | undefined;
  let storeDown = false;
  let revocationsDown = false;
  const down = () => new Error("connect ECONNREFUSED");
  const records = new Map<string, Uint8Array>();
  const fetchedRecordIndexes: number[] = [];
  const revocations = new Set<string>();
  const removed: string[] = [];
  let receiptUpdate = 0;
  let failReceiptUpdate: number | undefined;
  const receipts = new Map<
    string,
    {
      bytes: Uint8Array;
      leaseExpiresAt?: number;
      leaseId?: string;
      version: number;
    }
  >();
  const receiptStore: SecureTransferProtectedReceiptStore = {
    id: "memory-receipts",
    acquire: async ({ leaseExpiresAt, leaseId, now, receiptId }) => {
      const value = receipts.get(receiptId);
      if (value === undefined) return { status: "missing" };
      if (
        value.leaseId !== undefined &&
        value.leaseId !== leaseId &&
        (value.leaseExpiresAt ?? 0) > now
      )
        return { status: "busy" };
      value.leaseId = leaseId;
      value.leaseExpiresAt = leaseExpiresAt;
      return {
        protectedBytes: value.bytes.slice(),
        status: "acquired",
        version: String(value.version),
      };
    },
    create: async ({ protectedBytes, receiptId }) => {
      if (receipts.has(receiptId)) return "exists";
      receipts.set(receiptId, { bytes: protectedBytes.slice(), version: 0 });
      return "created";
    },
    release: async ({ leaseId, now, receiptId, version }) => {
      const value = receipts.get(receiptId);
      if (
        value !== undefined &&
        value.leaseId === leaseId &&
        (value.leaseExpiresAt ?? 0) > now &&
        value.version === Number(version)
      ) {
        delete value.leaseId;
        delete value.leaseExpiresAt;
      }
    },
    remove: async ({ leaseId, now, receiptId, version }) => {
      const value = receipts.get(receiptId);
      if (
        value === undefined ||
        value.leaseId !== leaseId ||
        (value.leaseExpiresAt ?? 0) <= now ||
        value.version !== Number(version)
      )
        return "conflict";
      receipts.delete(receiptId);
      return "removed";
    },
    update: async ({
      leaseExpiresAt,
      leaseId,
      now,
      protectedBytes,
      receiptId,
      version,
    }) => {
      receiptUpdate += 1;
      const value = receipts.get(receiptId);
      if (
        failReceiptUpdate === receiptUpdate ||
        value === undefined ||
        value.leaseId !== leaseId ||
        (value.leaseExpiresAt ?? 0) <= now ||
        value.version !== Number(version)
      )
        return { status: "conflict" };
      value.bytes = protectedBytes.slice();
      value.leaseExpiresAt = leaseExpiresAt;
      value.version += 1;
      return { status: "updated", version: String(value.version) };
    },
  };
  const receiptProtector: SecureTransferReceiptProtector = {
    id: "xor-test-only",
    open: async ({ protectedBytes }) =>
      Uint8Array.from(protectedBytes, (byte) => byte ^ 0xa5),
    protect: async ({ plaintext }) =>
      Uint8Array.from(plaintext, (byte) => byte ^ 0xa5),
  };
  const store: SecureTransferStore = {
    id: "memory-store",
    getRecord: async ({ recordIndex, transferId }) => {
      if (storeDown) throw down();
      fetchedRecordIndexes.push(recordIndex);
      return records.get(`${transferId}:${recordIndex}`)?.slice();
    },
    putRecord: async ({ bytes, recordIndex, transferId }) => {
      if (storeDown) throw down();
      if (recordIndex === failPutRecordIndex)
        throw new Error("simulated crash");
      const key = `${transferId}:${recordIndex}`;
      if (records.has(key)) return "exists";
      records.set(key, bytes.slice());
      return "created";
    },
    removeTransfer: async (transferId) => {
      removed.push(transferId);
      for (const key of [...records.keys()])
        if (key.startsWith(`${transferId}:`)) records.delete(key);
    },
  };
  const revocationKey = (transferId: string, descriptorHash: Uint8Array) =>
    `${transferId}:${Buffer.from(descriptorHash).toString("hex")}`;
  const revocationStore: SecureTransferRevocationStore = {
    id: "memory-revocations",
    has: async ({ descriptorHash, transferId }) => {
      if (revocationsDown) throw down();
      return revocations.has(revocationKey(transferId, descriptorHash));
    },
    put: async ({ descriptorHash, transferId }) => {
      const key = revocationKey(transferId, descriptorHash);
      if (revocations.has(key)) return "exists";
      revocations.add(key);
      return "created";
    },
  };
  const provider: SecureTransferCryptoProvider = {
    id: "test.crypto",
    maximumRecordCiphertextBytes: 9,
    maximumRecordPlaintextBytes: 8,
    protocol: "TEST-1",
    createCapability: async () => ({
      bytes: Uint8Array.of((capabilityId += 1)),
      protocol: "TEST-1",
      providerId: "test.crypto",
    }),
    openRecord: async ({ ciphertext, context }) => {
      if (ciphertext[0] !== context.recordIndex)
        throw new Error("record context mismatch");
      return ciphertext.slice(1);
    },
    sealRecord: async ({ context, plaintext }) =>
      Uint8Array.from([context.recordIndex, ...plaintext]),
  };
  let allow = true,
    epoch = 2,
    verified = true,
    failCleanup = false;
  const remove = store.removeTransfer;
  Object.assign(store, {
    removeTransfer: async (id: string) => {
      if (failCleanup) throw Error("offline");
      return remove(id);
    },
  });
  const client = createSecureTransferClient({
    access: {
      actor: {
        tenantId: "tenant",
        identityId,
        deviceId: "alice-phone",
        enrollmentRevision,
      },
      store: ledger,
      synthetic: true,
      verifyStopped: async ({ evidence }) => evidence === "verified",
      protector: receiptProtector,
      authorize: async () =>
        allow
          ? { allowed: true, currentMember: true, securityEpoch: epoch }
          : undefined,
    },
    cryptoProvider: provider,
    now: () => currentTime,
    policy: {
      maximumAttachmentBytes: 64,
      maximumDescriptorBytes: 2_048,
      maximumFutureSkewMs: 100,
      maximumMetadataBytes: 256,
      maximumRecordPlaintextBytes: 4,
      maximumRecords: 16,
      maximumTtlMs: 1_000,
    },
    resumable: {
      leaseDurationMs: 100,
      verifySource: async () => verified,
      createSha256: () => new Bun.CryptoHasher("sha256"),
      ...(useDefaultIdFactories
        ? {}
        : { leaseIdFactory: () => `lease-${receiptUpdate}` }),
      protector: receiptProtector,
      ...(useDefaultIdFactories ? {} : { receiptIdFactory: () => "receipt-1" }),
      store: receiptStore,
    },
    revocations: revocationStore,
    store,
    ...(useDefaultIdFactories
      ? {}
      : { transferIdFactory: () => `transfer-${(transferId += 1)}` }),
  });
  return {
    client,
    store,
    ledger,
    setVerified: (v: boolean) => (verified = v),
    setAllow: (v: boolean) => (allow = v),
    setEpoch: (v: number) => (epoch = v),
    setCleanupFailure: (v: boolean) => (failCleanup = v),
    fetchedRecordIndexes,
    records,
    receiptStore,
    receipts,
    removed,
    revocations,
    setFailReceiptUpdate: (value: number | undefined) => {
      failReceiptUpdate = value;
    },
    setFailPutRecordIndex: (value: number | undefined) => {
      failPutRecordIndex = value;
    },
    setNow: (value: number) => {
      currentTime = value;
    },
    setRevocationsDown: (value: boolean) => {
      revocationsDown = value;
    },
    setStoreDown: (value: boolean) => {
      storeDown = value;
    },
  };
};

export const upload = (
  surface: ReturnType<typeof createSurface>,
  attachmentId = "attachment-1",
) =>
  surface.client.upload({
    attachmentId,
    body: new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(Uint8Array.of(1, 2, 3));
        controller.enqueue(Uint8Array.of(4, 5, 6, 7, 8, 9));
        controller.close();
      },
    }),
    byteLength: 9,
    contentType: "application/octet-stream",
    conversationId: "conversation-1",
    expiresAt: 1_500,
    fileName: "private.bin",
    senderDeviceId: "alice-phone",
  });

export const binding = {
  sourceVersion: "v1",
  sourceSha256: new Bun.CryptoHasher("sha256")
    .update(Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8, 9))
    .digest("hex"),
};
export const resumableMetadata = {
  ...binding,
  source: (offset: number) => resumableSource(offset),
  attachmentId: "attachment-1",
  byteLength: 9,
  contentType: "application/octet-stream",
  conversationId: "conversation-1",
  expiresAt: 1_500,
  fileName: "private.bin",
  senderDeviceId: "alice-phone",
} as const;

export const resumableSource = async (offset: number) =>
  Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8, 9).slice(offset);
