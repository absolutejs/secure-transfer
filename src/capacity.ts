import type { AttachmentStore, AttachmentTransaction as Tx } from "./storage";
import type { TransferCleanup } from "./ledger";
import { SecureTransferProtocolError } from "./errors";

export type TransferLimits = {
  bytes: number;
  records: number;
  uploads: number;
};
export type TransferCapacityPolicy = {
  tenant: TransferLimits;
  user: TransferLimits;
  inactivityMs: number;
  cleanupLeaseMs: number;
};
export type TransferAllocation = TransferCleanup &
  TransferLimits & {
    owner: string;
    touched: number;
    status: "staging" | "active" | "retiring" | "quarantine";
    writer?: string;
    claim?: { token: string; until: number };
  };
const fields = ["bytes", "records", "uploads"] as const;
function check(v: unknown): asserts v {
  if (!v)
    throw new SecureTransferProtocolError(
      "Transfer capacity, inventory or worker state is invalid.",
    );
}
function positive(v: number) {
  check(Number.isSafeInteger(v) && v > 0);
}
function text(v: string) {
  check(
    typeof v === "string" && v.trim() && v.length <= 512 && !v.includes("\0"),
  );
}
export const allocationKey = (hash: string) => "live:" + hash;
export async function allocation(
  tx: Tx,
  hash: string,
): Promise<TransferAllocation | null> {
  const raw = await tx.get(allocationKey(hash));
  return raw === null ? null : JSON.parse(raw);
}
export async function capacityPolicy(tx: Tx): Promise<TransferCapacityPolicy> {
  const raw = await tx.get("capacity");
  check(raw);
  return JSON.parse(raw);
}
const empty = () => ({ bytes: 0, records: 0, uploads: 0 });
async function adjust(
  tx: Tx,
  owner: string,
  delta: TransferLimits,
  sign: 1 | -1,
) {
  const policy = await capacityPolicy(tx);
  for (const kind of ["tenant", "user"] as const) {
    const key = kind === "tenant" ? "usage" : "usage:" + owner;
    const usage: TransferLimits =
      JSON.parse((await tx.get(key)) ?? "null") ?? empty();
    for (const k of fields) {
      const value = usage[k] + sign * delta[k];
      check(Number.isSafeInteger(value) && value >= 0);
      if (value > policy[kind][k])
        throw new SecureTransferProtocolError(
          "Transfer " + kind + " " + k + " quota exceeded.",
        );
      usage[k] = value;
    }
    await tx.put(key, JSON.stringify(usage));
  }
}
export async function readTransferUsage(
  store: AttachmentStore,
  tenantId: string,
  owner: string,
) {
  text(tenantId);
  text(owner);
  return store.transaction(tenantId, async (tx) => ({
    policy: await capacityPolicy(tx),
    tenant: (JSON.parse((await tx.get("usage")) ?? "null") ??
      empty()) as TransferLimits,
    user: (JSON.parse((await tx.get("usage:" + owner)) ?? "null") ??
      empty()) as TransferLimits,
  }));
}
export async function saveAllocation(tx: Tx, row: TransferAllocation) {
  await tx.put(allocationKey(row.hash), JSON.stringify(row));
}
export async function allocate(
  tx: Tx,
  item: TransferCleanup,
  owner: string,
  records: number,
  ceiling: number,
  at: number,
  status: TransferAllocation["status"],
) {
  positive(records);
  positive(ceiling);
  positive(records * ceiling);
  text(owner);
  check(!(await allocation(tx, item.hash)));
  const row: TransferAllocation = {
    ...item,
    owner,
    records,
    bytes: records * ceiling,
    uploads: status === "staging" ? 1 : 0,
    status,
    touched: at,
  };
  await adjust(tx, owner, row, 1);
  await saveAllocation(tx, row);
}
export async function activate(tx: Tx, row: TransferAllocation, now: number) {
  check(
    row.status === "staging" &&
      !row.writer &&
      now < row.expiresAt &&
      now - row.touched < (await capacityPolicy(tx)).inactivityMs,
  );
  await adjust(tx, row.owner, { ...empty(), uploads: 1 }, -1);
  await saveAllocation(tx, {
    ...row,
    uploads: 0,
    status: "active",
    touched: now,
  });
}
export async function release(tx: Tx, row: TransferAllocation) {
  check(!row.writer && row.status === "retiring");
  await adjust(tx, row.owner, row, -1);
  await tx.delete(allocationKey(row.hash));
}
export type TransferInventoryEntry = {
  item: TransferCleanup;
  owner: string;
  records: number;
  recordCeiling: number;
  state: "active" | "retiring" | "quarantine" | "absent";
};
export type TransferCutover = {
  tenantId: string;
  reviewer: string;
  evidence: string;
  writersStopped: true;
  inventoryComplete: true;
  policy: TransferCapacityPolicy;
  inventory: TransferInventoryEntry[];
};
export async function transferKey(values: string[]) {
  return Array.from(
    new Uint8Array(
      await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(JSON.stringify(values)),
      ),
    ),
    (v) => v.toString(16).padStart(2, "0"),
  ).join("");
}
/** Trusted offline administration only. Include every legacy ID, even if already removed. */
export async function initializeTransferCapacity(
  store: AttachmentStore,
  input: TransferCutover,
) {
  const {
    tenantId,
    policy,
    inventory,
    reviewer,
    evidence,
    writersStopped,
    inventoryComplete,
  } = structuredClone(input);
  text(tenantId);
  text(reviewer);
  text(evidence);
  check(writersStopped === true && inventoryComplete === true);
  positive(policy.inactivityMs);
  positive(policy.cleanupLeaseMs);
  for (const k of fields) {
    positive(policy.tenant[k]);
    positive(policy.user[k]);
    check(policy.user[k] <= policy.tenant[k]);
  }
  return store.transaction(tenantId, async (tx) => {
    check((await tx.get("capacity")) === null);
    const seen = new Map<string, TransferInventoryEntry>();
    await tx.put("capacity", JSON.stringify(policy));
    for (const entry of inventory) {
      const { item, owner, records, recordCeiling, state } = entry;
      for (const field of [
        owner,
        item.storeId,
        item.transferId,
        item.senderDeviceId,
        item.attachmentId,
        item.conversationId,
      ])
        text(field);
      check(
        ["active", "retiring", "quarantine", "absent"].includes(state) &&
          /^[0-9a-f]{64}$/.test(item.hash) &&
          !seen.has(item.hash),
      );
      positive(item.expiresAt);
      seen.set(item.hash, entry);
      const id = await transferKey([item.storeId, item.transferId]);
      const known = await tx.get(id);
      check(known === item.hash || (!known && state === "quarantine"));
      if (!known) await tx.put(id, item.hash);
      const head = JSON.parse(
        (await tx.get(
          await transferKey([tenantId, item.conversationId, item.attachmentId]),
        )) ?? "null",
      );
      if (state === "active") {
        check(
          head?.hash === item.hash &&
            !head.revoked &&
            !(await tx.get("revoked:" + item.hash)),
        );
        for (const key of Object.keys(item) as (keyof TransferCleanup)[])
          check(item[key] === head[key]);
      }
      if (state !== "absent")
        await allocate(
          tx,
          item,
          owner,
          records,
          recordCeiling,
          Date.now(),
          state,
        );
      const queue = "cleanup:" + item.hash;
      if (state === "retiring") {
        check(await tx.get("revoked:" + item.hash));
        await tx.put(queue, JSON.stringify(item));
      } else if ((await tx.get(queue)) !== null) await tx.put(queue, "done");
      if (state === "quarantine" || state === "absent")
        await tx.put(
          "revoked:" + item.hash,
          JSON.stringify({ reviewer, evidence, state }),
        );
    }
    let after = "";
    for (;;) {
      const rows = await tx.list("", after, 200);
      for (const [key, value] of rows) {
        after = key;
        if (!/^[a-f0-9]{64}$/.test(key)) continue;
        if (/^[a-f0-9]{64}$/.test(value)) {
          const entry = seen.get(value);
          check(
            entry &&
              key ===
                (await transferKey([
                  entry.item.storeId,
                  entry.item.transferId,
                ])),
          );
        } else {
          const h = JSON.parse(value);
          const entry = seen.get(h.hash);
          check(
            entry &&
              (h.revoked ||
                entry.state === "active" ||
                entry.state === "quarantine"),
          );
        }
      }
      if (rows.length < 200) break;
    }
    await tx.put(
      "capacity-review",
      JSON.stringify({ reviewer, evidence, inventory, policy }),
    );
  });
}
/** Trusted operational inventory, never exposed to unverified callers. */
export async function listTransferAllocations(
  store: AttachmentStore,
  tenantId: string,
  after = "",
  limit = 50,
) {
  text(tenantId);
  positive(limit);
  check(limit <= 500 && (!after || /^live:[0-9a-f]{64}$/.test(after)));
  return store.transaction(tenantId, async (tx) =>
    (await tx.list("live:", after, limit)).map(([cursor, value]) => ({
      cursor,
      allocation: JSON.parse(value) as TransferAllocation,
    })),
  );
}
