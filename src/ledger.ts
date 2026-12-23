import {
  encodeSecureTransferDescriptor,
  decodeSecureTransferDescriptor,
  hashSecureTransferDescriptor,
} from "./codec";
import {
  SecureTransferProtocolError,
  SecureTransferRevokedError,
} from "./errors";
import type {
  SecureTransferDescriptor as Descriptor,
  SecureTransferReceiptProtector,
  SecureTransferStore,
  SecureTransferReplacementAuthenticatedContext,
} from "./types";
import type { AttachmentStore, AttachmentTransaction } from "./storage";
export type TransferActor = {
  tenantId: string;
  identityId: string;
  deviceId: string;
  enrollmentRevision: number;
};
export type TransferSourceBinding = {
  sourceVersion: string;
  sourceSha256: string;
};
type Subject = Pick<
  Descriptor,
  "attachmentId" | "conversationId" | "senderDeviceId" | "expiresAt"
>;
type Action =
  | "upload"
  | "begin"
  | "resume"
  | "read"
  | "commit"
  | "range"
  | "prepare"
  | "activate"
  | "revoke"
  | "notice"
  | "adopt"
  | "cleanup"
  | "recover"
  | "remove";
type Detail = {
  receiptId?: string;
  source?: TransferSourceBinding;
  authorityEvidence?: string;
  epoch?: number;
  previousHash?: string;
  revokerDeviceId?: string;
  authenticatedContext?: SecureTransferReplacementAuthenticatedContext;
  range?: { start: number; endExclusive: number };
  reason?: string;
};
export type TransferAccess = {
  actor: TransferActor;
  store: AttachmentStore;
  protector: SecureTransferReceiptProtector;
  synthetic?: true;
  authorize: (
    input: TransferActor &
      Subject &
      Detail & { action: Action; transferId?: string; descriptorHash?: string },
  ) => Promise<
    { allowed: true; currentMember: true; securityEpoch: number } | undefined
  >;
};
export type TransferCleanup = {
  attachmentId: string;
  conversationId: string;
  senderDeviceId: string;
  transferId: string;
  storeId: string;
  expiresAt: number;
  hash: string;
};
type Head = TransferCleanup & {
  revision: number;
  epoch: number;
  sealed?: string;
  previousHash?: string;
  revoked?: true;
  activation?: string;
};
function requireValid(value: unknown): asserts value {
  if (!value)
    throw new SecureTransferProtocolError(
      "Transfer scope, permission or attachment revision is invalid.",
    );
}
function text(v: string) {
  return (
    typeof v === "string" &&
    v.trim().length > 0 &&
    v.length <= 512 &&
    !v.includes("\0")
  );
}
const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (v) => v.toString(16).padStart(2, "0")).join("");
const digest = async (value: string) =>
  hex(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)),
    ),
  );
const fingerprint = async (d: Descriptor) =>
  hex(await hashSecureTransferDescriptor(d));
const ref = (d: Descriptor, hash: string): TransferCleanup => ({
  attachmentId: d.attachmentId,
  conversationId: d.conversationId,
  senderDeviceId: d.senderDeviceId,
  transferId: d.transferId,
  storeId: d.storeId,
  expiresAt: d.expiresAt,
  hash,
});
export function createLedger(
  access: TransferAccess,
  objects: SecureTransferStore,
  now: () => number,
  max: number,
) {
  requireValid(
    access?.actor &&
      typeof access.store?.transaction === "function" &&
      typeof access.authorize === "function" &&
      typeof access.protector?.protect === "function" &&
      typeof access.protector.open === "function",
  );
  const { actor: raw, store, authorize, protector } = access;
  const actor = Object.freeze({
    tenantId: raw.tenantId,
    identityId: raw.identityId,
    deviceId: raw.deviceId,
    enrollmentRevision: raw.enrollmentRevision,
  });
  requireValid(
    text(actor.tenantId) &&
      text(actor.identityId) &&
      text(actor.deviceId) &&
      Number.isSafeInteger(actor.enrollmentRevision) &&
      actor.enrollmentRevision > 0,
  );
  requireValid(
    store.durability === "durable" ||
      (access.synthetic === true && store.durability === "synthetic"),
  );
  const run = <T>(fn: (tx: AttachmentTransaction) => Promise<T>) =>
    store.transaction(actor.tenantId, fn);
  const scope = JSON.stringify(actor);
  const headKey = (d: Subject) =>
    digest(JSON.stringify([actor.tenantId, d.conversationId, d.attachmentId]));
  const idKey = (d: TransferCleanup) =>
    digest(JSON.stringify([d.storeId, d.transferId]));
  const fresh = (d: Subject) => {
    const at = now();
    requireValid(
      Number.isSafeInteger(at) &&
        at >= 0 &&
        Number.isSafeInteger(d.expiresAt) &&
        at < d.expiresAt,
    );
  };
  const allow = async (
    action: Action,
    d: Subject,
    extras: Detail = {},
    hash?: string,
  ) => {
    const unexpired = !["cleanup", "remove", "revoke", "notice"].includes(
      action,
    );
    if (unexpired) fresh(d);
    if (["upload", "resume", "begin"].includes(action))
      requireValid(d.senderDeviceId === actor.deviceId);
    const r = await authorize(
      structuredClone({
        ...actor,
        action,
        attachmentId: d.attachmentId,
        conversationId: d.conversationId,
        senderDeviceId: d.senderDeviceId,
        expiresAt: d.expiresAt,
        ...("transferId" in d
          ? { transferId: (d as Descriptor).transferId }
          : {}),
        descriptorHash: hash,
        ...extras,
      }),
    );
    requireValid(
      r?.allowed === true &&
        r.currentMember === true &&
        Number.isSafeInteger(r.securityEpoch) &&
        r.securityEpoch >= 0 &&
        (extras.epoch === undefined || extras.epoch === r.securityEpoch),
    );
    if (unexpired) fresh(d);
    return r.securityEpoch;
  };
  const read = async (
    tx: AttachmentTransaction,
    key: string,
  ): Promise<Head | null> => JSON.parse((await tx.get(key)) ?? "null");
  const active = (head: Head | null, hash: string) => {
    if (!head || head.revoked || head.hash !== hash)
      throw new SecureTransferRevokedError(
        "Attachment missing, revoked or superseded.",
      );
    return head;
  };
  const current = async (d: Descriptor, action: Action, extra: Detail = {}) => {
    const hash = await fingerprint(d),
      key = await headKey(d);
    const epoch = await allow(action, d, extra, hash);
    const h = await run(async (tx) => active(await read(tx, key), hash));
    requireValid(epoch >= h.epoch);
    fresh(d);
    return h;
  };
  async function reserve(d: Descriptor, base?: Descriptor) {
    const hash = await fingerprint(d),
      k = await idKey(ref(d, hash)),
      head = await headKey(d),
      prior = base && (await fingerprint(base));
    await run(async (tx) => {
      const before = await read(tx, head);
      if (prior) active(before, prior);
      else requireValid(!before);
      requireValid((await tx.get(k)) === null);
      await tx.put(k, hash);
    });
  }
  async function install(
    d: Descriptor,
    action: "upload" | "resume" | "adopt" | "activate",
    details: Detail = {},
    previous?: Descriptor,
    cleanup = false,
  ) {
    const hash = await fingerprint(d),
      item = ref(d, hash),
      key = await headKey(d),
      id = await idKey(item);
    const previousHash = previous && (await fingerprint(previous));
    await allow(action, d, { ...details, previousHash }, hash);
    const binding = "descriptor:" + key + ":" + hash;
    const plaintext = encodeSecureTransferDescriptor(d);
    let sealed: string;
    try {
      const protectedBytes = await protector.protect({
        receiptId: binding,
        plaintext,
      });
      requireValid(
        protectedBytes.length > 0 && protectedBytes.length <= max * 2 + 1024,
      );
      let binary = "";
      for (const b of protectedBytes) binary += String.fromCharCode(b);
      sealed = btoa(binary);
    } finally {
      plaintext.fill(0);
    }
    const epoch = await allow(action, d, { ...details, previousHash }, hash);
    const activation = JSON.stringify([
      previousHash,
      details.epoch,
      details.reason,
      details.authenticatedContext?.senderId,
    ]);
    return run(async (tx) => {
      const old = await read(tx, key);
      const known = await tx.get(id);
      if (old?.hash === hash) {
        requireValid(
          !old.revoked &&
            old.activation === activation &&
            epoch >= old.epoch &&
            known === hash,
        );
        if (
          previous &&
          previousHash &&
          cleanup &&
          (await tx.get("cleanup:" + previousHash)) === null
        )
          await tx.put(
            "cleanup:" + previousHash,
            JSON.stringify(ref(previous, previousHash)),
          );
        fresh(d);
        return "exists" as const;
      }
      if (previous && previousHash) {
        const prior = active(old, previousHash);
        requireValid(epoch >= prior.epoch);
        await tx.put(
          "revoked:" + prior.hash,
          JSON.stringify({
            revision: prior.revision,
            at: now(),
            actor,
            reason: "superseded",
          }),
        );
        if (cleanup)
          await tx.put(
            "cleanup:" + prior.hash,
            JSON.stringify(ref(previous, prior.hash)),
          );
      } else requireValid(!old);
      requireValid(
        known === hash ||
          ((action === "adopt" || action === "activate") && known === null),
      );
      if (known === null) await tx.put(id, hash);
      requireValid((await tx.get("revoked:" + hash)) === null);
      fresh(d);
      const revision = (old?.revision ?? 0) + 1;
      await tx.put(
        key,
        JSON.stringify({
          ...item,
          revision,
          epoch,
          sealed,
          previousHash,
          activation,
        }),
      );
      await tx.put(
        "audit:" + hash,
        JSON.stringify({
          action,
          actor,
          revision,
          previousHash,
          at: now(),
          evidence: details.authorityEvidence,
        }),
      );
      fresh(d);
      return "created" as const;
    });
  }
  async function revoke(
    d: Descriptor,
    action: "notice" | "revoke" | "remove",
    extras: Detail = {},
    cleanup = true,
  ) {
    const hash = await fingerprint(d),
      key = await headKey(d);
    const epoch = await allow(action, d, extras, hash);
    return run(async (tx) => {
      const h = await read(tx, key);
      requireValid(h && h.hash === hash && epoch >= h.epoch);
      const result = h.revoked ? "exists" : "created";
      if (!h.revoked) {
        await tx.put(
          key,
          JSON.stringify({
            ...ref(d, hash),
            revision: h.revision + 1,
            epoch,
            revoked: true,
          }),
        );
        await tx.put(
          "revoked:" + hash,
          JSON.stringify({ at: now(), actor, ...extras }),
        );
      }
      if (cleanup && (await tx.get("cleanup:" + hash)) === null)
        await tx.put("cleanup:" + hash, JSON.stringify(ref(d, hash)));
      return result as "created" | "exists";
    });
  }
  async function clean(job: TransferCleanup) {
    const k = "cleanup:" + job.hash;
    try {
      requireValid(objects.id === job.storeId);
      await allow("cleanup", job, {}, job.hash);
      const id = await idKey(job);
      const pending = await run(async (tx) => {
        requireValid(
          (await tx.get(id)) === job.hash &&
            (await tx.get("revoked:" + job.hash)),
        );
        const value = await tx.get(k);
        if (value === "done") return false;
        requireValid(value === JSON.stringify(job));
        return true;
      });
      if (pending) {
        await objects.removeTransfer(job.transferId);
        await run((tx) => tx.put(k, "done"));
      }
      return true;
    } catch {
      return false;
    }
  }
  return {
    actor,
    scope,
    allow,
    install,
    revoke,
    current,
    reserve,
    fresh,
    cleanup: async (d: Descriptor) => clean(ref(d, await fingerprint(d))),
    async drain(limit = 50) {
      requireValid(Number.isSafeInteger(limit) && limit > 0 && limit <= 500);
      const jobs = await run((tx) => tx.pending(limit));
      let removed = 0;
      for (const raw of jobs) if (await clean(JSON.parse(raw))) removed++;
      return { examined: jobs.length, removed, pending: jobs.length - removed };
    },
    async recover(conversationId: string, attachmentId: string) {
      const key = await digest(
        JSON.stringify([actor.tenantId, conversationId, attachmentId]),
      );
      const h = await run((tx) => read(tx, key));
      requireValid(
        h &&
          !h.revoked &&
          h.sealed &&
          h.conversationId === conversationId &&
          h.attachmentId === attachmentId,
      );
      await allow("recover", h, {}, h.hash);
      const bytes = await protector.open({
        receiptId: "descriptor:" + key + ":" + h.hash,
        protectedBytes: Uint8Array.from(atob(h.sealed), (b) => b.charCodeAt(0)),
      });
      try {
        const d = decodeSecureTransferDescriptor(bytes, max);
        requireValid((await fingerprint(d)) === h.hash);
        await current(d, "recover");
        return { descriptor: d, revision: h.revision };
      } finally {
        bytes.fill(0);
      }
    },
  };
}
