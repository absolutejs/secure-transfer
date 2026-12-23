import { expect, test } from "bun:test";
import {
  createSurface,
  upload,
  binding,
  resumableMetadata,
  resumableSource,
} from "./surface";
import {
  createSyntheticAttachmentStore,
  type SecureTransferReplacement,
  type SecureTransferDescriptor,
} from "../src";
const input = { ...binding, receiptId: "receipt-1", source: resumableSource };
for (const mode of ["range", "full"])
  for (const failure of ["expiry", "permission"])
    test(mode + " aborts staged writes on " + failure, async () => {
      const f = createSurface(),
        d = await upload(f);
      let writes = 0,
        commits = 0,
        aborts = 0;
      const sink = {
        write: async () => {
          writes++;
          if (failure === "expiry") f.setNow(d.expiresAt);
          else f.setAllow(false);
        },
        commit: async () => {
          commits++;
        },
        abort: async () => {
          aborts++;
        },
      };
      await expect(
        mode === "range"
          ? f.client.downloadRange(d, { start: 0, endExclusive: 8 }, sink)
          : f.client.download(d, sink),
      ).rejects.toThrow();
      expect({ writes, commits, aborts }).toEqual({
        writes: 1,
        commits: 0,
        aborts: 1,
      });
    });
test("a lost completion response replays only the exact protected result", async () => {
  const f = createSurface();
  await f.client.beginResumableUpload(resumableMetadata);
  const update = f.receiptStore.update;
  let n = 0;
  Object.assign(f.receiptStore, {
    update: async (i: Parameters<typeof update>[0]) => {
      const result = await update(i);
      if (++n === 6) throw Error("lost acknowledgement");
      return result;
    },
  });
  await expect(f.client.resumeUpload(input)).rejects.toThrow(
    "lost acknowledgement",
  );
  f.setNow(1101);
  const retry = {
    ...input,
    source: async () => {
      throw Error("unexpected source read");
    },
  };
  const d = await f.client.resumeUpload(retry);
  expect(f.records.size).toBe(3);
  expect(await f.client.resumeUpload(retry)).toEqual(d);
  expect(
    await f.client.recoverAttachment(d.conversationId, d.attachmentId),
  ).toEqual({ descriptor: d, revision: 1 });
  await f.client.revoke({ descriptor: d, revokerDeviceId: "alice-phone" });
  await expect(f.client.resumeUpload(retry)).rejects.toThrow();
});
test("changed source, unverified version and legacy receipts stay blocked", async () => {
  const f = createSurface();
  await expect(
    f.client.beginResumableUpload({
      ...resumableMetadata,
      sourceSha256: "0".repeat(64),
    }),
  ).rejects.toThrow("digest");
  await f.client.beginResumableUpload(resumableMetadata);
  await expect(
    f.client.resumeUpload({ ...input, sourceVersion: "another" }),
  ).rejects.toThrow("mismatch");
  f.setVerified(false);
  await expect(f.client.resumeUpload(input)).rejects.toThrow("verified");
  f.setVerified(true);
  let reads = 0;
  await expect(
    f.client.resumeUpload({
      ...input,
      source: async (offset) => {
        const bytes = await resumableSource(offset);
        if (++reads === 2) bytes[0] = 99;
        return bytes;
      },
    }),
  ).rejects.toThrow("immutable");
  await expect(
    f.client.recoverAttachment("conversation-1", "attachment-1"),
  ).rejects.toThrow();
});
type Fixture = ReturnType<typeof createSurface>;
const prepare = async (
  f: Fixture,
  previousDescriptor: SecureTransferDescriptor,
  securityEpoch = 2,
) =>
  f.client.prepareReplacement({
    previousDescriptor,
    securityEpoch,
    reason: "device-recovery",
    replacement: { ...resumableMetadata, body: await resumableSource(0) },
  });
const activate = (
  f: Fixture,
  previousDescriptor: SecureTransferDescriptor,
  replacement: SecureTransferReplacement,
) =>
  f.client.activateReplacement({
    previousDescriptor,
    replacement,
    authenticatedContext: {
      conversationId: previousDescriptor.conversationId,
      purpose: "secure-transfer.replacement",
      securityEpoch: replacement.securityEpoch,
      senderId: "alice-phone",
    },
    removeSupersededCiphertext: true,
  });
test("one activation wins, exact retry is idempotent and stale activation stays rejected", async () => {
  const f = createSurface(),
    d = await upload(f);
  const a = await prepare(f, d),
    b = await prepare(f, d);
  const results = await Promise.allSettled([
    activate(f, d, a),
    activate(f, d, b),
  ]);
  expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
  const winner = results[0]?.status === "fulfilled" ? a : b;
  expect((await activate(f, d, winner)).revocation).toBe("exists");
  expect(
    (await f.client.recoverAttachment(d.conversationId, d.attachmentId))
      .revision,
  ).toBe(2);
  f.setEpoch(3);
  await expect(activate(f, d, winner)).rejects.toThrow();
});
test("reviewed offline adoption, storage outage and cleanup recovery", async () => {
  const old = createSurface(),
    d = await upload(old);
  const ledger = createSyntheticAttachmentStore(),
    f = createSurface(false, ledger);
  await expect(
    f.client.recoverAttachment(d.conversationId, d.attachmentId),
  ).rejects.toThrow();
  f.setAllow(false);
  await expect(f.client.adoptDescriptor(d, "ticket")).rejects.toThrow();
  f.setAllow(true);
  expect(await f.client.adoptDescriptor(d, "ticket")).toBe("created");
  expect(await f.client.adoptDescriptor(d, "ticket")).toBe("exists");
  f.setCleanupFailure(true);
  expect(
    (await f.client.revoke({ descriptor: d, revokerDeviceId: "alice-phone" }))
      .ciphertextRemoved,
  ).toBe(false);
  const next = createSurface(false, ledger);
  await expect(
    next.client.recoverAttachment(d.conversationId, d.attachmentId),
  ).rejects.toThrow();
  expect(await next.client.drainCleanup()).toEqual({
    examined: 1,
    removed: 1,
    pending: 0,
  });
  expect(next.removed).toEqual([d.transferId]);
  expect((await next.client.drainCleanup()).examined).toBe(0);
  await expect(next.client.adoptDescriptor(d, "ticket")).rejects.toThrow();
});

test("receipt contract 1 cannot be resumed or silently upgraded", async () => {
  const f = createSurface();
  await f.client.beginResumableUpload(resumableMetadata);
  const row = f.receipts.get("receipt-1")!;
  const decoded = JSON.parse(
    new TextDecoder().decode(row.bytes.map((n) => n ^ 0xa5)),
  );
  const { descriptor, phase, nextRecordIndex } = decoded;
  row.bytes = new TextEncoder()
    .encode(JSON.stringify({ contract: 1, descriptor, phase, nextRecordIndex }))
    .map((n) => n ^ 0xa5);
  let reads = 0;
  await expect(
    f.client.resumeUpload({
      ...input,
      source: async (offset) => {
        reads++;
        return resumableSource(offset);
      },
    }),
  ).rejects.toThrow();
  expect(reads).toBe(0);
  expect(f.records.size).toBe(0);
});
test("matching source metadata cannot authorize a different device enrollment", async () => {
  const f = createSurface();
  await f.client.beginResumableUpload(resumableMetadata);
  const next = createSurface(false, f.ledger, 2);
  next.receipts.set("receipt-1", f.receipts.get("receipt-1")!);
  await expect(next.client.resumeUpload(input)).rejects.toThrow("owner");
  expect(next.records.size).toBe(0);
});
