import { SecureTransferConfigurationError } from "./errors";

export type AttachmentTransaction = {
  get: (key: string) => Promise<string | null>;
  put: (key: string, value: string) => Promise<void>;
  delete: (key: string) => Promise<void>;
  list: (
    prefix: string,
    after: string,
    limit: number,
  ) => Promise<[string, string][]>;
  pending: (limit: number, after?: string) => Promise<string[]>;
};
export type AttachmentStore = {
  durability: "durable" | "synthetic";
  transaction<T>(
    tenantId: string,
    fn: (tx: AttachmentTransaction) => Promise<T>,
  ): Promise<T>;
};
export const SECURE_TRANSFER_LEDGER_MIGRATION = `CREATE TABLE IF NOT EXISTS absolute_transfer_tenants (
 tenant_id text PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS absolute_transfer_state (
 tenant_id text NOT NULL REFERENCES absolute_transfer_tenants(tenant_id),
 entry_id text NOT NULL,
 payload text NOT NULL,
 pending boolean NOT NULL,
 PRIMARY KEY(tenant_id,entry_id)
);
CREATE INDEX IF NOT EXISTS absolute_transfer_scan ON absolute_transfer_state(tenant_id,entry_id COLLATE "C");
CREATE INDEX IF NOT EXISTS absolute_transfer_pending ON absolute_transfer_state(tenant_id,entry_id) WHERE pending;`;

export type TransferSqlClient = {
  transaction<T>(
    fn: (
      query: (
        text: string,
        params: unknown[],
      ) => Promise<readonly Record<string, unknown>[]>,
    ) => Promise<T>,
  ): Promise<T>;
};
const pending = (key: string, value: string) =>
  key.startsWith("cleanup:") && value !== "done";
export function createPostgresAttachmentStore({
  client,
  durability,
}: {
  client: TransferSqlClient;
  durability: "local-wal" | "synchronous-replica";
}): AttachmentStore {
  if (
    !client?.transaction ||
    !["local-wal", "synchronous-replica"].includes(durability)
  )
    throw new SecureTransferConfigurationError(
      "A transactional PostgreSQL client and durability policy are required.",
    );
  return {
    durability: "durable",
    transaction(tenant, fn) {
      return client.transaction(async (query) => {
        const [settings] = await query(
          "SELECT current_setting('fsync') AS fsync,current_setting('synchronous_standby_names') AS replicas",
          [],
        );
        if (
          settings?.fsync !== "on" ||
          (durability === "synchronous-replica" &&
            !String(settings.replicas ?? "").trim())
        )
          throw new SecureTransferConfigurationError(
            "PostgreSQL durability unavailable.",
          );
        await query(
          durability === "local-wal"
            ? "SET LOCAL synchronous_commit='on'"
            : "SET LOCAL synchronous_commit='remote_apply'",
          [],
        );
        await query(
          "INSERT INTO absolute_transfer_tenants(tenant_id) VALUES($1) ON CONFLICT(tenant_id) DO UPDATE SET tenant_id=excluded.tenant_id",
          [tenant],
        );
        return fn({
          async get(key) {
            const [row] = await query(
              "SELECT payload FROM absolute_transfer_state WHERE tenant_id=$1 AND entry_id=$2",
              [tenant, key],
            );
            return row ? String(row.payload) : null;
          },
          async put(key, value) {
            await query(
              "INSERT INTO absolute_transfer_state(tenant_id,entry_id,payload,pending) VALUES($1,$2,$3,$4) ON CONFLICT(tenant_id,entry_id) DO UPDATE SET payload=excluded.payload,pending=excluded.pending",
              [tenant, key, value, pending(key, value)],
            );
          },
          async delete(key) {
            await query(
              "DELETE FROM absolute_transfer_state WHERE tenant_id=$1 AND entry_id=$2",
              [tenant, key],
            );
          },
          async list(prefix, after, limit) {
            return (
              await query(
                'SELECT entry_id,payload FROM absolute_transfer_state WHERE tenant_id=$1 AND left(entry_id,length($2::text))=$2 AND entry_id COLLATE "C" > $3 ORDER BY entry_id COLLATE "C" LIMIT $4',
                [tenant, prefix, after, limit],
              )
            ).map(
              (r) =>
                [String(r.entry_id), String(r.payload)] as [string, string],
            );
          },
          async pending(limit, after = "") {
            return (
              await query(
                "SELECT payload FROM absolute_transfer_state WHERE tenant_id=$1 AND pending AND entry_id > $3 ORDER BY entry_id LIMIT $2",
                [tenant, limit, after],
              )
            ).map((r) => String(r.payload));
          },
        });
      });
    },
  };
}
export function createSyntheticAttachmentStore(): AttachmentStore {
  const state = new Map<string, Map<string, string>>();
  let tail = Promise.resolve();
  return {
    durability: "synthetic",
    transaction(tenant, fn) {
      const work = tail.then(async () => {
        const data = new Map(state.get(tenant));
        const result = await fn({
          get: async (key) => data.get(key) ?? null,
          put: async (k, v) => {
            data.set(k, v);
          },
          delete: async (k) => {
            data.delete(k);
          },
          list: async (prefix, after, limit) =>
            [...data]
              .filter(([k]) => k.startsWith(prefix) && k > after)
              .sort(([a], [b]) => (a < b ? -1 : 1))
              .slice(0, limit),
          pending: async (limit, after = "") =>
            [...data]
              .filter(([k, v]) => k > after && pending(k, v))
              .sort(([a], [b]) => (a < b ? -1 : 1))
              .slice(0, limit)
              .map(([, v]) => v),
        });
        state.set(tenant, data);
        return result;
      });
      tail = work.then(
        () => {},
        () => {},
      );
      return work;
    },
  };
}
