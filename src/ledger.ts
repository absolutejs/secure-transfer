import {
  allocation,
  allocate,
  activate,
  release,
  capacityPolicy,
  saveAllocation,
  type TransferAllocation,
} from "./capacity";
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
  | "cancel"
  | "confirm-stopped"
  | "recover"
  | "remove";
type Detail = {
  writer?: string;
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
  verifyStopped: (
    proof: TransferActor &
      TransferCleanup & { writer: string; evidence: string },
  ) => Promise<boolean>;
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
  ceiling: number,
) {
  requireValid(
    access?.actor &&
      typeof access.store?.transaction === "function" &&
      typeof access.authorize === "function" &&
      typeof access.verifyStopped === "function" &&
      typeof access.protector?.protect === "function" &&
      typeof access.protector.open === "function",
  );
  const { actor: raw, store, authorize, protector, verifyStopped } = access;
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
    const unexpired = ![
      "cleanup",
      "cancel",
      "confirm-stopped",
      "remove",
      "revoke",
      "notice",
    ].includes(action);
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
    const h = await run(async (tx) => {
      const head = active(await read(tx, key), hash);
      const charge = await allocation(tx, hash);
      requireValid(
        charge?.status === "active" &&
          charge.records === d.recordCount &&
          charge.bytes >= d.plaintextBytes,
      );
      return head;
    });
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
      fresh(d);
      await allocate(
        tx,
        ref(d, hash),
        actor.identityId,
        d.recordCount,
        ceiling,
        now(),
        "staging",
      );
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
      const charge = await allocation(tx, hash);
      if (old?.hash === hash) {
        requireValid(charge?.status === "active");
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
      if (known === null) {
        await allocate(
          tx,
          item,
          actor.identityId,
          d.recordCount,
          ceiling,
          now(),
          "active",
        );
        await tx.put(id, hash);
      } else {
        requireValid(charge && charge.owner === actor.identityId);
        await activate(tx, charge, now());
      }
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
      await capacityPolicy(tx);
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
  async function write(
    d: Descriptor,
    input: Parameters<SecureTransferStore["putRecord"]>[0],
    checkLive: () => Promise<void>,
  ) {
    const hash = await fingerprint(d),
      token = crypto.randomUUID();
    await run(async (tx) => {
      const row = await allocation(tx, hash);
      requireValid(
        row &&
          row.owner === actor.identityId &&
          row.status === "staging" &&
          !row.writer &&
          now() - row.touched < (await capacityPolicy(tx)).inactivityMs &&
          input.bytes.length <= row.bytes / row.records,
      );
      fresh(d);
      await saveAllocation(tx, { ...row, touched: now(), writer: token });
    });
    try {
      await checkLive();
      await run(async (tx) => {
        const current = await allocation(tx, hash);
        requireValid(
          current?.writer === token &&
            current.status === "staging" &&
            now() - current.touched < (await capacityPolicy(tx)).inactivityMs,
        );
        fresh(d);
      });
    } catch (error) {
      await run(async (tx) => {
        const current = await allocation(tx, hash);
        if (current?.writer === token) {
          delete current.writer;
          await saveAllocation(tx, current);
        }
      });
      throw error;
    }
    const result = await objects.putRecord(input);
    if (result === "created")
      await run(async (tx) => {
        const row = await allocation(tx, hash);
        requireValid(row && row.writer === token);
        delete row.writer;
        await saveAllocation(tx, { ...row, touched: now() });
      });
    return result;
  }
  function jobFor(row: TransferAllocation): TransferCleanup {
    const {
      hash,
      attachmentId,
      conversationId,
      senderDeviceId,
      transferId,
      storeId,
      expiresAt,
    } = row;
    return {
      attachmentId,
      conversationId,
      senderDeviceId,
      transferId,
      storeId,
      expiresAt,
      hash,
    };
  }
  async function retire(
    tx: AttachmentTransaction,
    row: TransferAllocation,
    reason: string,
  ) {
    requireValid(row.status !== "quarantine");
    if (row.status === "retiring") return;
    if (row.status === "active") {
      const key = await headKey(row),
        h = await read(tx, key);
      if (h?.hash === row.hash && !h.revoked)
        await tx.put(
          key,
          JSON.stringify({
            ...jobFor(row),
            revision: h.revision + 1,
            epoch: h.epoch,
            revoked: true,
          }),
        );
    }
    if (!(await tx.get("revoked:" + row.hash)))
      await tx.put(
        "revoked:" + row.hash,
        JSON.stringify({ at: now(), actor, reason }),
      );
    await tx.put("cleanup:" + row.hash, JSON.stringify(jobFor(row)));
    await saveAllocation(tx, { ...row, status: "retiring" });
  }
  async function touch(d: Descriptor) {
    const hash = await fingerprint(d);
    await run(async (tx) => {
      const row = await allocation(tx, hash);
      requireValid(
        row &&
          row.status === "staging" &&
          row.owner === actor.identityId &&
          now() - row.touched < (await capacityPolicy(tx)).inactivityMs,
      );
      fresh(d);
      await saveAllocation(tx, { ...row, touched: now() });
    });
  }
  async function abandon(d: Descriptor) {
    const hash = await fingerprint(d);
    await run(async (tx) => {
      const row = await allocation(tx, hash);
      if (row?.status === "staging" && row.owner === actor.identityId)
        await retire(tx, row, "failed");
    });
  }
  async function cancelUpload(transferId: string, reason: string) {
    requireValid(text(transferId) && text(reason));
    const id = await digest(JSON.stringify([objects.id, transferId]));
    const item = await run(async (tx) =>
      allocation(tx, (await tx.get(id)) ?? ""),
    );
    requireValid(
      item && item.status === "staging" && item.owner === actor.identityId,
    );
    await allow("cancel", item, { reason }, item.hash);
    await run(async (tx) => {
      const row = await allocation(tx, item.hash);
      requireValid(row && row.status === "staging");
      await retire(tx, row, reason);
    });
  }
  async function confirmStopped(input: {
    hash: string;
    writer: string;
    evidence: string;
  }) {
    const { hash, writer, evidence } = input;
    requireValid(text(evidence) && text(writer) && /^[a-f0-9]{64}$/.test(hash));
    const row = await run((tx) => allocation(tx, hash));
    requireValid(
      row &&
        row.writer === writer &&
        row.status === "retiring" &&
        row.storeId === objects.id,
    );
    requireValid(
      (await verifyStopped({ ...actor, ...jobFor(row), writer, evidence })) ===
        true,
    );
    await allow(
      "confirm-stopped",
      row,
      { authorityEvidence: evidence, writer },
      hash,
    );
    await run(async (tx) => {
      const current = await allocation(tx, hash);
      requireValid(
        current && current.writer === writer && current.status === "retiring",
      );
      await tx.put(
        "stopped:" + hash,
        JSON.stringify({ writer, evidence, actor, at: now() }),
      );
      delete current.writer;
      await saveAllocation(tx, current);
    });
  }
  async function scan(limit: number) {
    await run(async (tx) => {
      const policy = await capacityPolicy(tx);
      const items = await tx.list("live:", (await tx.get("scan")) ?? "", limit);
      for (const [, raw] of items) {
        const row: TransferAllocation = JSON.parse(raw);
        if (row.status === "quarantine" || row.status === "retiring") continue;
        const at = now();
        requireValid(Number.isSafeInteger(at) && at >= 0);
        if (row.expiresAt <= at) await retire(tx, row, "expired");
        else if (
          row.status === "staging" &&
          at - row.touched >= policy.inactivityMs
        )
          await retire(tx, row, "inactive");
      }
      await tx.put("scan", items.length === limit ? items.at(-1)![0] : "");
    });
  }
  async function clean(job: TransferCleanup, draining = false) {
    const k = "cleanup:" + job.hash,
      token = crypto.randomUUID();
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
        const row = await allocation(tx, job.hash);
        requireValid(
          row &&
            !row.writer &&
            row.status !== "quarantine" &&
            JSON.stringify(jobFor(row)) ===
              JSON.stringify(jobFor(job as TransferAllocation)) &&
            value !== null,
        );
        const at = now(),
          until = at + (await capacityPolicy(tx)).cleanupLeaseMs;
        requireValid(
          Number.isSafeInteger(until) && (!row.claim || row.claim.until <= at),
        );
        await saveAllocation(tx, {
          ...row,
          status: "retiring",
          claim: { token, until },
        });
        return true;
      });
      if (!pending) return !draining;
      try {
        await allow("cleanup", job, {}, job.hash);
        await run(async (tx) => {
          const row = await allocation(tx, job.hash);
          requireValid(row?.claim?.token === token && row.claim.until > now());
        });
        await objects.removeTransfer(job.transferId);
        await run(async (tx) => {
          const row = await allocation(tx, job.hash);
          requireValid(row?.claim?.token === token);
          await release(tx, row);
          await tx.put(k, "done");
        });
        return true;
      } catch {
        await run(async (tx) => {
          const row = await allocation(tx, job.hash);
          if (row?.claim?.token === token) {
            delete row.claim;
            await saveAllocation(tx, row);
          }
        });
        return false;
      }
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
    touch,
    write,
    abandon,
    cancelUpload,
    confirmStopped,
    fresh,
    cleanup: async (d: Descriptor) => clean(ref(d, await fingerprint(d))),
    async drain(limit = 50) {
      requireValid(Number.isSafeInteger(limit) && limit > 0 && limit <= 500);
      await scan(limit);
      const jobs = await run(async (tx) => {
        const after = (await tx.get("drain")) ?? "";
        let batch = await tx.pending(limit, after);
        if (!batch.length && after) batch = await tx.pending(limit);
        await tx.put(
          "drain",
          batch.length === limit
            ? "cleanup:" + JSON.parse(batch.at(-1)!).hash
            : "",
        );
        return batch;
      });
      let removed = 0;
      for (const raw of jobs) if (await clean(JSON.parse(raw), true)) removed++;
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
