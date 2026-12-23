import { expect } from "bun:test";
import {
  initializeTransferCapacity,
  listTransferAllocations,
  readTransferUsage,
  type AttachmentStore,
} from "../src";
import { createSurface, upload, cutover } from "./surface";
const usage = (store: AttachmentStore) =>
  readTransferUsage(store, "tenant", "alice");
export async function migration(store: AttachmentStore) {
  const f = createSurface(false, store);
  await expect(upload(f)).rejects.toThrow();
  const old = createSurface();
  await upload(old);
  const row = (await listTransferAllocations(old.ledger, "tenant"))[0]!
    .allocation;
  const {
    hash,
    transferId,
    conversationId,
    storeId,
    attachmentId,
    senderDeviceId,
    expiresAt,
  } = row;
  const legacy = await old.ledger.transaction("tenant", (tx) =>
    tx.list("", "", 100),
  );
  await store.transaction("tenant", async (tx) => {
    for (const [k, v] of legacy)
      if (/^[a-f0-9]{64}$/.test(k)) await tx.put(k, v);
  });
  await expect(
    initializeTransferCapacity(store, { ...cutover, inventory: [] }),
  ).rejects.toThrow();
  const inventory = [
    {
      item: {
        hash,
        transferId,
        conversationId,
        storeId,
        attachmentId,
        senderDeviceId,
        expiresAt,
      },
      owner: "alice",
      recordCeiling: 9,
      records: 3,
      state: "active" as const,
    },
  ];
  await initializeTransferCapacity(store, { ...cutover, inventory });
  expect((await usage(store)).tenant.bytes).toBe(27);
  expect(
    (await f.client.recoverAttachment(conversationId, attachmentId)).descriptor
      .transferId,
  ).toBe(transferId);
  await expect(
    initializeTransferCapacity(store, { ...cutover, inventory }),
  ).rejects.toThrow();
}
