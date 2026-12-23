import { beforeEach, describe, expect, test } from "bun:test";
import {
  watchSecureTransferSweeps,
  type SecureTransferDescriptor,
  type SecureTransferLifecycleStore,
  type SecureTransferSink,
} from "../src";
import {
  clearTransferHealthLog,
  clearTransferSweeps,
  createSecureTransferHealthChecks,
  type SecureTransferHealthCheckName,
  type SecureTransferHealthOptions,
} from "../src/health";
import { createSurface, upload } from "./surface";

beforeEach(() => {
  clearTransferHealthLog();
  clearTransferSweeps();
});

const run = async (
  name: SecureTransferHealthCheckName,
  options: SecureTransferHealthOptions = {},
) => {
  const check = createSecureTransferHealthChecks({
    graceMs: 0,
    ...options,
  }).find((entry) => entry.name === name);
  if (!check) throw new Error(`no check ${name}`);
  return check.check();
};

const sink = (): SecureTransferSink => ({
  abort: async () => {},
  commit: async () => {},
  write: async () => {},
});

const download = (
  surface: ReturnType<typeof createSurface>,
  descriptor: SecureTransferDescriptor,
) => surface.client.download(descriptor, sink());

describe("secure transfer health", () => {
  test("quiet is never broken; the sweep check comes with its interval", async () => {
    expect(
      createSecureTransferHealthChecks().map((check) => check.name),
    ).toEqual([
      "transfer_store",
      "transfer_crypto",
      "transfer_revocations",
      "transfer_receipts",
      "transfer_downloads",
    ]);
    const checks = createSecureTransferHealthChecks({
      graceMs: 0,
      sweepEveryMs: 60_000,
    });
    expect(checks.map((check) => check.name)).toContain("transfer_sweeps");
    for (const check of checks) {
      expect((await check.check()).status).toBe("pass");
      expect(check.describe?.source).toBe("@absolutejs/secure-transfer");
    }
  });

  test("an upload and download pass every check they touch", async () => {
    const surface = createSurface();
    await download(surface, await upload(surface));
    for (const name of [
      "transfer_store",
      "transfer_crypto",
      "transfer_revocations",
      "transfer_downloads",
    ] as const) {
      const result = await run(name);
      expect(result.status).toBe("pass");
      expect(result.observed?.successes).toBeGreaterThan(0);
    }
  });

  test("a store that goes down fails storage", async () => {
    const surface = createSurface();
    const descriptor = await upload(surface);
    surface.setStoreDown(true);
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(download(surface, descriptor)).rejects.toThrow();
    const store = await run("transfer_store");
    expect(store.status).toBe("fail");
    expect(store.message).toBe(
      "The ciphertext store failed 3 times in a row: it can't be reached",
    );
    expect(store.observed?.failing).toEqual(["getRecord"]);
  });

  test("revocations that can't be read fail, since downloads fail closed", async () => {
    const surface = createSurface();
    const descriptor = await upload(surface);
    surface.setRevocationsDown(true);
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(download(surface, descriptor)).rejects.toThrow();
    const revocations = await run("transfer_revocations");
    expect(revocations.status).toBe("fail");
    expect(revocations.observed?.failing).toEqual(["has"]);
  });

  test("tampered or missing records warn downloads, not the crypto provider", async () => {
    const surface = createSurface();
    const descriptor = await upload(surface);
    for (const [key, bytes] of surface.records)
      surface.records.set(key, Uint8Array.of(99, ...bytes.slice(1)));
    for (let attempt = 0; attempt < 5; attempt += 1)
      await expect(download(surface, descriptor)).rejects.toThrow();
    const downloads = await run("transfer_downloads");
    expect(downloads.status).toBe("warn");
    expect(downloads.message).toBe(
      "Downloading attachments failed 5 times in a row: records don't open (tampered or corrupt ciphertext, or the wrong key)",
    );
    expect(JSON.stringify(downloads)).not.toContain("private.bin");
    expect((await run("transfer_crypto")).observed?.failures).toBe(0);
  });

  test("expired and revoked attachments don't count against downloads", async () => {
    const surface = createSurface();
    const descriptor = await upload(surface);
    const revoked = await upload(surface, "attachment-2");
    await surface.client.revoke({
      descriptor: revoked,
      revokerDeviceId: "alice-phone",
    });
    await expect(download(surface, revoked)).rejects.toThrow("revoked");
    surface.setNow(2_000);
    await expect(download(surface, descriptor)).rejects.toThrow();
    expect((await run("transfer_downloads")).observed?.failures).toBe(0);
  });

  test("sweeps that stop finishing warn; failing ones fail", async () => {
    let at = Date.now();
    const options = { now: () => at, sweepEveryMs: 60_000 };
    let failing = false;
    const lifecycle: Pick<SecureTransferLifecycleStore, "id" | "sweepExpired"> =
      {
        id: "lifecycle",
        sweepExpired: async () => {
          if (failing) throw new Error("connect ECONNREFUSED");
          return { examinedRecords: 0, removedRecords: 0, truncated: false };
        },
      };
    const store = watchSecureTransferSweeps(lifecycle);
    const checks = createSecureTransferHealthChecks({ graceMs: 0, ...options });
    const sweeps = checks.find((check) => check.name === "transfer_sweeps");
    if (!sweeps) throw new Error("no sweep check");
    at += 3 * 60_000;
    const never = await sweeps.check();
    expect(never.status).toBe("warn");
    expect(never.message).toContain("No expiry sweep has finished in 3 min");

    await store.sweepExpired({ expiresAtOrBefore: 1, maximumRecords: 10 });
    at = Date.now();
    expect((await sweeps.check()).status).toBe("pass");

    failing = true;
    for (let attempt = 0; attempt < 3; attempt += 1)
      await expect(
        store.sweepExpired({ expiresAtOrBefore: 1, maximumRecords: 10 }),
      ).rejects.toThrow();
    expect((await sweeps.check()).status).toBe("fail");
    expect(store.id).toBe("lifecycle");
  });
});
