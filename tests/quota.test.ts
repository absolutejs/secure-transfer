import { migration } from "./migration";
import { test, expect } from "bun:test";
import {
  initializeTransferCapacity,
  listTransferAllocations,
  readTransferUsage,
  createSyntheticAttachmentStore,
  type AttachmentStore,
} from "../src";
import {
  createSurface,
  upload,
  cutover,
  resumableMetadata,
  resumableSource,
  binding,
} from "./surface";
const usage = (store: AttachmentStore) =>
  readTransferUsage(store, "tenant", "alice");
const rows = (store: AttachmentStore) =>
  listTransferAllocations(store, "tenant");
test("tenant and user limits are atomic and include outstanding reservations", async () => {
  const ledger = createSyntheticAttachmentStore();
  await initializeTransferCapacity(ledger, {
    ...cutover,
    inventory: [],
    policy: {
      ...cutover.policy,
      tenant: { bytes: 54, records: 6, uploads: 2 },
      user: { bytes: 27, records: 3, uploads: 1 },
    },
  });
  const a = createSurface(true, ledger);
  const calls = await Promise.allSettled([
    upload(a, "first"),
    upload(a, "second"),
  ]);
  expect(calls.filter((r) => r.status === "fulfilled")).toHaveLength(1);
  expect((await usage(ledger)).user).toEqual({
    bytes: 27,
    records: 3,
    uploads: 0,
  });
  await upload(createSurface(true, ledger, 1, "bob"), "third");
  await expect(
    upload(createSurface(true, ledger, 1, "carol"), "fourth"),
  ).rejects.toThrow("quota");
  expect((await usage(ledger)).tenant.records).toBe(6);
});
test("failed write is held across expiry until audited proof and successful cleanup", async () => {
  const f = createSurface();
  f.setFailPutRecordIndex(1);
  await expect(upload(f)).rejects.toThrow();
  f.setNow(2000);
  expect((await f.client.drainCleanup()).pending).toBe(1);
  const { writer, hash } = (await rows(f.ledger))[0]!.allocation;
  const proof = { writer: writer!, hash, evidence: "verified" };
  await expect(
    f.client.confirmUploadStopped({ ...proof, evidence: "invalid" }),
  ).rejects.toThrow();
  await expect(
    f.client.confirmUploadStopped({ ...proof, writer: "old" }),
  ).rejects.toThrow();
  await f.client.confirmUploadStopped(proof);
  await expect(f.client.confirmUploadStopped(proof)).rejects.toThrow();
  f.setCleanupFailure(true);
  expect((await f.client.drainCleanup()).pending).toBe(1);
  expect((await usage(f.ledger)).user.bytes).toBe(27);
  f.setCleanupFailure(false);
  expect((await f.client.drainCleanup()).removed).toBe(1);
  expect((await usage(f.ledger)).user.bytes).toBe(0);
  expect(f.records.size).toBe(0);
});
test("inactive and canceled uploads cannot resume or consume extra slots", async () => {
  for (const cancel of [false, true]) {
    const f = createSurface();
    const { receiptId, transferId } =
      await f.client.beginResumableUpload(resumableMetadata);
    expect((await usage(f.ledger)).tenant.uploads).toBe(1);
    if (cancel) await f.client.cancelUpload(transferId, "withdrawn");
    else f.setNow(1400);
    await expect(
      f.client.resumeUpload({ ...binding, receiptId, source: resumableSource }),
    ).rejects.toThrow();
    expect((await f.client.drainCleanup()).removed).toBe(1);
    expect((await usage(f.ledger)).tenant.uploads).toBe(0);
  }
});
test("one cleanup wins, busy jobs do not starve later work", async () => {
  const f = createSurface();
  f.setCleanupFailure(true);
  for (const name of ["a", "b"])
    await f.client.revoke({
      descriptor: await upload(f, name),
      revokerDeviceId: "alice-phone",
    });
  f.setCleanupFailure(false);
  let count = 0;
  const remove = f.store.removeTransfer;
  f.store.removeTransfer = async (id) => {
    count++;
    await Bun.sleep(15);
    return remove(id);
  };
  const jobs = await Promise.all([
    f.client.drainCleanup(2),
    f.client.drainCleanup(2),
  ]);
  expect(count).toBe(2);
  expect(jobs.reduce((n, r) => n + r.removed, 0)).toBe(2);
  expect((await usage(f.ledger)).tenant.bytes).toBe(0);
});
test("competing uploads reserve independently and the losing upload retires", async () => {
  const f = createSurface();
  const result = await Promise.allSettled([upload(f), upload(f)]);
  expect(result.filter((r) => r.status === "fulfilled")).toHaveLength(1);
  await f.client.drainCleanup();
  expect(f.records.size).toBe(3);
  expect((await usage(f.ledger)).tenant.records).toBe(3);
  f.setNow(1500);
  await f.client.drainCleanup();
  expect(f.records.size).toBe(0);
});
test("offline cutover rejects incomplete inventory and preserves the protected head", () =>
  migration(createSyntheticAttachmentStore()));

test("idle cutoff holds capacity until an outstanding write actually finishes", async () => {
  const f = createSurface();
  const original = f.store.putRecord;
  let enter!: () => void, resume!: () => void;
  const started = new Promise<void>((resolve) => {
    enter = resolve;
  });
  const wait = new Promise<void>((resolve) => {
    resume = resolve;
  });
  let calls = 0;
  f.store.putRecord = async (input) => {
    calls++;
    enter();
    await wait;
    return original(input);
  };
  const work = upload(f);
  await started;
  f.setNow(1400);
  expect((await f.client.drainCleanup()).pending).toBe(1);
  expect(f.removed.length).toBe(0);
  resume();
  await expect(work).rejects.toThrow();
  await f.client.drainCleanup();
  expect(calls).toBe(1);
  expect(f.records.size).toBe(0);
  expect((await usage(f.ledger)).tenant.bytes).toBe(0);
});
test("inactive upload slots and record budgets reject before source reads", async () => {
  for (const dimension of ["uploads", "records"]) {
    const s = createSyntheticAttachmentStore();
    const bounds = {
      ...cutover.policy.user,
      [dimension]: dimension === "uploads" ? 1 : 3,
    };
    await initializeTransferCapacity(s, {
      ...cutover,
      inventory: [],
      policy: { ...cutover.policy, user: bounds },
    });
    const f = createSurface(true, s);
    await f.client.beginResumableUpload(resumableMetadata);
    let reads = 0;
    await expect(
      f.client.beginResumableUpload({
        ...resumableMetadata,
        attachmentId: "extra",
        source: async () => {
          reads++;
          return new Uint8Array();
        },
      }),
    ).rejects.toThrow("quota");
    expect(reads).toBe(0);
  }
});
