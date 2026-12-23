import { test, expect } from "bun:test";
import { SQL } from "bun";
import {
  SECURE_TRANSFER_LEDGER_MIGRATION,
  createPostgresAttachmentStore,
  type TransferSqlClient,
} from "../src";
import {
  createSurface,
  upload,
  resumableMetadata,
  resumableSource,
} from "./surface";
test.skipIf(!process.env.TRANSFER_TEST_POSTGRES)(
  "PostgreSQL migration, replacement contention, restart, cleanup and rollback",
  async () => {
    const db = new SQL(process.env.TRANSFER_TEST_POSTGRES!);
    try {
      for (let i = 0; i < 2; i++)
        await db.unsafe(SECURE_TRANSFER_LEDGER_MIGRATION).simple();
      const client: TransferSqlClient = {
        transaction: async (fn) =>
          db.begin(async (tx) => fn(async (q, p) => await tx.unsafe(q, p))),
      };
      const store = () =>
        createPostgresAttachmentStore({ client, durability: "local-wal" });
      const f = createSurface(false, store());
      const d = await upload(f);
      const prepare = () =>
        f.client.prepareReplacement({
          previousDescriptor: d,
          reason: "membership-change",
          securityEpoch: 2,
          replacement: {
            ...resumableMetadata,
            body: Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8, 9),
          },
        });
      const first = await prepare(),
        second = await prepare();
      const contenders = [first, second].map(async (replacement) =>
        createSurface(false, store()).client.activateReplacement({
          previousDescriptor: d,
          replacement,
          authenticatedContext: {
            conversationId: d.conversationId,
            purpose: "secure-transfer.replacement",
            securityEpoch: 2,
            senderId: "alice-phone",
          },
        }),
      );
      const results = await Promise.allSettled(contenders);
      expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
      const winner = results[0]?.status === "fulfilled" ? first : second;
      const next = createSurface(false, store());
      const restored = await next.client.recoverAttachment(
        d.conversationId,
        d.attachmentId,
      );
      expect(restored).toEqual({
        revision: 2,
        descriptor: winner.replacementDescriptor,
      });
      next.setCleanupFailure(true);
      expect(
        (
          await next.client.revoke({
            descriptor: restored.descriptor,
            revokerDeviceId: "alice-phone",
          })
        ).ciphertextRemoved,
      ).toBe(false);
      expect(
        (await createSurface(false, store()).client.drainCleanup()).removed,
      ).toBe(1);
      await expect(
        f.client.recoverAttachment(d.conversationId, d.attachmentId),
      ).rejects.toThrow();
      await expect(
        store().transaction("test", async (tx) => {
          await tx.put("probe", "partial");
          throw Error("rollback");
        }),
      ).rejects.toThrow();
      expect(
        await store().transaction("test", (tx) => tx.get("probe")),
      ).toBeNull();
      expect(
        await store().transaction("other", (tx) => tx.pending(10)),
      ).toEqual([]);
    } finally {
      await db.close();
    }
  },
);
