/**
 * `@absolutejs/secure-transfer/health` — the health checks of encrypted
 * transfers, for `@absolutejs/health`. Each check is described, so a status
 * page can import it. All of them are for the team.
 *
 *   const checker = createHealthChecker({
 *     checks: createSecureTransferHealthChecks(),
 *   });
 *
 * Nothing to wire: `createSecureTransferClient` records each call to the
 * ciphertext store, the crypto provider, the revocation store and the
 * resumable-receipt store, and how each download went. The process that runs
 * expiry sweeps wraps its store with `watchSecureTransferSweeps` and passes
 * `sweepEveryMs` for a sixth check. Downloads only warn: descriptors come
 * from other people, and one shouldn't be able to fail our health. Messages
 * name calls and outcome kinds only: never a transfer, attachment,
 * conversation, file name or content.
 */
import type {
  CheckResult,
  HealthCheckDefinition,
  HealthDescription,
  HealthStatus,
} from "@absolutejs/health";
import {
  lastTransferSweeps,
  transferCounts,
  transferHealthEvents,
  type TransferFailureKind,
  type TransferHealthEvent,
  type TransferHealthSeries,
} from "./healthLog";

export {
  clearTransferHealthLog,
  clearTransferSweeps,
  recordTransferFailure,
  recordTransferProblem,
  recordTransferSuccess,
  TRANSFER_FAILURE,
  transferFailure,
  transferFailureKind,
  watchTransferCalls,
  type TransferFailureKind,
  type TransferHealthEvent,
  type TransferHealthSeries,
} from "./healthLog";

export type SecureTransferHealthCheckName =
  | "transfer_store"
  | "transfer_crypto"
  | "transfer_revocations"
  | "transfer_receipts"
  | "transfer_downloads"
  | "transfer_sweeps";

export type SecureTransferHealthOptions = {
  /** Suggested status page heading, for checks you make public. */
  group?: string;
  /** The window failures are counted over. Default 15 min. */
  windowMs?: number;
  /** Failures in a row, with no success between, that fail a check. Default 3. */
  failAfter?: number;
  /** After the checks are created, how long a failing check passes (with
   *  `observed.wouldBe`). Default 2 min. */
  graceMs?: number;
  /** How often this process runs expiry sweeps through
   *  `watchSecureTransferSweeps`. Adds `transfer_sweeps`, which warns when
   *  none has finished in twice this long. */
  sweepEveryMs?: number;
  /** Leave out checks for parts the app doesn't use. */
  exclude?: readonly SecureTransferHealthCheckName[];
  /** Per check: change its title, impact, audience, group or summary. */
  describe?: Partial<
    Record<SecureTransferHealthCheckName, Partial<HealthDescription>>
  >;
  /** Clock, for tests. */
  now?: () => number;
};

const SOURCE = "@absolutejs/secure-transfer";
const MINUTE = 60_000;
const DEFAULT_WINDOW_MS = 15 * MINUTE;
const DEFAULT_GRACE_MS = 2 * MINUTE;
const DEFAULT_FAIL_AFTER = 3;
/* Half of them failing is broken, even when others get through. */
const BROKEN_SHARE = 0.5;
const ATTEMPTS_TO_JUDGE = 5;

/* Refused credentials or missing tables stop everything until fixed. */
const LASTING: readonly TransferHealthEvent["kind"][] = [
  "credentials",
  "schema",
];
const REASONS: Partial<Record<TransferFailureKind, string>> = {
  busy: ": it is rate limiting or out of capacity",
  conflict: ": writes keep colliding",
  credentials: ": it refuses the app's credentials",
  down: ": it can't be reached",
  error:
    ": records don't open (tampered or corrupt ciphertext, or the wrong key)",
  full: ": it is out of space",
  permission: ": it refuses the app's role",
  protocol:
    ": records are missing, the wrong size, or descriptors don't match this store and policy",
  readonly: ": it only accepts reads",
  rejected: ": it refuses the request",
  schema: ": its tables are missing or out of date",
  timeout: ": it doesn't answer in time",
  unsafe: ": resuming isn't safe and the upload must restart",
};

const verdict = (
  status: HealthStatus,
  message: string,
  observed?: Record<string, unknown>,
): CheckResult => ({ message, status, ...(observed && { observed }) });

const failuresInRow = (events: readonly TransferHealthEvent[]) =>
  events.slice(events.findLastIndex((event) => event.ok) + 1);

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;
const times = (count: number) => plural(count, "time", "times");

const reason = (events: readonly TransferHealthEvent[]) => {
  const [first] = events;
  return first &&
    first.kind !== "success" &&
    events.every((event) => event.kind === first.kind)
    ? (REASONS[first.kind] ?? "")
    : "";
};

const minutes = (ms: number) => `${Math.max(1, Math.round(ms / MINUTE))} min`;

export const createSecureTransferHealthChecks = (
  options: SecureTransferHealthOptions = {},
) => {
  const now = options.now ?? Date.now;
  const createdAt = now();
  const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
  const failAfter = options.failAfter ?? DEFAULT_FAIL_AFTER;
  const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
  const excluded = new Set(options.exclude ?? []);
  const inWindow = `in the last ${Math.round(windowMs / MINUTE)} min`;

  const graced = (result: CheckResult): CheckResult =>
    result.status !== "pass" && now() - createdAt < graceMs
      ? verdict("pass", `Starting: ${result.message}`, {
          ...result.observed,
          wouldBe: result.status,
        })
      : result;

  const checks: HealthCheckDefinition[] = [];
  const add = (
    name: SecureTransferHealthCheckName,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    check: () => CheckResult | Promise<CheckResult>,
  ) => {
    if (excluded.has(name)) return;
    const audience =
      options.describe?.[name]?.audience ?? description.audience ?? "team";
    checks.push({
      check: async () => graced(await check()),
      describe: {
        impact: "degraded",
        ...(options.group && audience === "public" && { group: options.group }),
        ...description,
        ...options.describe?.[name],
        audience,
        source: SOURCE,
      },
      kind: "readiness",
      name,
    });
  };

  /* Each part is judged by itself, so one that always fails can't hide behind
   * the others. */
  const judge = (
    series: TransferHealthSeries,
    words: { failed: string; working: string },
    settings: { quiet?: TransferFailureKind; share?: number } = {},
  ) => {
    const since = now() - windowMs;
    const tolerated = settings.share ?? 0;
    const events = transferHealthEvents(series).filter(
      (event) => event.at >= since,
    );
    const byPart = Map.groupBy(events, (event) => event.key);
    const parts = [...byPart].map(([key, own]) => {
      const counts = transferCounts(series, key, since);
      return {
        counts,
        failures: own.filter((event) => !event.ok),
        key,
        row: failuresInRow(own),
        share: counts.failed / Math.max(1, counts.failed + counts.ok),
      };
    });
    const worst = parts.toSorted((a, b) => b.row.length - a.row.length);
    const observed = {
      failing: parts
        .filter((part) => part.failures.length > 0)
        .map((part) => part.key),
      failures: parts.reduce((sum, part) => sum + part.counts.failed, 0),
      failuresInRow: worst[0]?.row.length ?? 0,
      successes: parts.reduce((sum, part) => sum + part.counts.ok, 0),
      windowMs,
    };
    const stays = worst.find(({ row }) => {
      const last = row.at(-1);
      return last !== undefined && LASTING.includes(last.kind);
    });
    if (stays)
      return verdict(
        "fail",
        `${words.failed}${reason(stays.row.slice(-1))}`,
        observed,
      );
    const [longest] = worst;
    if (longest && longest.row.length >= failAfter)
      return verdict(
        "fail",
        `${words.failed} ${times(longest.row.length)} in a row${reason(longest.row)}`,
        observed,
      );
    const message = (part: (typeof parts)[number]) =>
      `${words.failed} ${times(part.counts.failed)} ${inWindow}${reason(part.failures)}`;
    const broken = parts.find(
      ({ counts, share }) =>
        counts.failed + counts.ok >= ATTEMPTS_TO_JUDGE && share >= BROKEN_SHARE,
    );
    if (broken) return verdict("fail", message(broken), observed);
    // A quiet kind only counts in a row or as a broken share: anyone can
    // send one forged request.
    const some = parts.find(
      ({ failures, share }) =>
        failures.some((event) => event.kind !== settings.quiet) &&
        share >= tolerated,
    );
    if (some) return verdict("warn", message(some), observed);
    return verdict("pass", words.working, observed);
  };

  /* Expiry sweeps run on the app's own schedule: failing ones fail, and
   * none finishing in two rounds warns (expired ciphertext is kept). */
  const sweeps = (everyMs: number): CheckResult => {
    const result = judge("sweep", {
      failed: "An expiry sweep failed",
      working: "Expiry sweeps run",
    });
    if (result.status === "fail") return result;
    const finished = [...lastTransferSweeps().values()];
    const last = finished.length === 0 ? undefined : Math.max(...finished);
    const since = now() - (last ?? createdAt);
    if (since <= 2 * everyMs) return result;
    return verdict(
      "warn",
      last === undefined
        ? `No expiry sweep has finished in ${minutes(since)}, so expired ciphertext is kept (is the sweep running in this process?)`
        : `The last expiry sweep finished ${minutes(since)} ago, so expired ciphertext is kept`,
      { ...result.observed, sinceLastSweep: since },
    );
  };

  add(
    "transfer_store",
    {
      impact: "partial_outage",
      summary:
        "The ciphertext store fails, so attachments can't be uploaded, downloaded or removed. Refused credentials fail at once.",
      title: "Attachment storage",
    },
    () =>
      judge("store", {
        failed: "The ciphertext store failed",
        working: "The ciphertext store answers",
      }),
  );

  add(
    "transfer_crypto",
    {
      impact: "partial_outage",
      summary:
        "The crypto provider fails to create keys or seal records, so attachments can't be uploaded.",
      title: "Attachment encryption",
    },
    () =>
      judge("crypto", {
        failed: "The crypto provider failed",
        working: "The crypto provider answers",
      }),
  );

  add(
    "transfer_revocations",
    {
      impact: "partial_outage",
      summary:
        "The revocation store fails. Downloads fail closed without it, and revocations can't be recorded. Missing tables fail at once.",
      title: "Attachment revocations",
    },
    () =>
      judge("revocations", {
        failed: "The revocation store failed",
        working: "The revocation store answers",
      }),
  );

  add(
    "transfer_receipts",
    {
      summary:
        "The resumable-receipt store or its protector fails, so interrupted uploads can't resume.",
      title: "Resumable uploads",
    },
    () =>
      judge("receipts", {
        failed: "The resumable-receipt store failed",
        working: "The resumable-receipt store answers",
      }),
  );

  add(
    "transfer_downloads",
    {
      summary:
        "Downloads keep failing: missing or tampered records, or descriptors that don't match. Expired and revoked attachments don't count. Warns only, since descriptors come from other people.",
      title: "Attachment downloads",
    },
    () => {
      const result = judge("download", {
        failed: "Downloading attachments failed",
        working: "Attachments download",
      });
      return result.status === "fail" ? { ...result, status: "warn" } : result;
    },
  );

  const everyMs = options.sweepEveryMs;
  if (everyMs !== undefined)
    add(
      "transfer_sweeps",
      {
        summary:
          "Expiry sweeps fail, or none has finished in twice their interval, so expired ciphertext, tombstones or receipts are kept past their time.",
        title: "Attachment expiry",
      },
      () => sweeps(everyMs),
    );

  return checks;
};
