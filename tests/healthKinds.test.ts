import { describe, expect, test } from "bun:test";
import { transferFailure, transferFailureKind } from "../src/health";

describe("secure transfer failure kinds", () => {
  test("S3 errors by name and $metadata status", () => {
    const s3 = (name: string, httpStatusCode: number) =>
      Object.assign(new Error(name), {
        $metadata: { httpStatusCode },
        name,
      });
    expect(transferFailureKind(s3("InvalidAccessKeyId", 403))).toBe(
      "credentials",
    );
    expect(transferFailureKind(s3("AccessDenied", 403))).toBe("permission");
    expect(transferFailureKind(s3("NoSuchBucket", 404))).toBe("configuration");
    expect(transferFailureKind(s3("SlowDown", 503))).toBe("busy");
    expect(transferFailureKind(s3("InternalError", 500))).toBe("down");
  });

  test("filesystem errno codes", () => {
    const fs = (code: string) =>
      Object.assign(new Error(`${code}: operation failed`), { code });
    expect(transferFailureKind(fs("ENOSPC"))).toBe("full");
    expect(transferFailureKind(fs("EACCES"))).toBe("permission");
    expect(transferFailureKind(fs("EROFS"))).toBe("readonly");
    expect(transferFailureKind(fs("EMFILE"))).toBe("busy");
  });

  test("refused credentials, Redis words, AggregateError and hints", () => {
    expect(transferFailureKind({ code: "28P01" })).toBe("credentials");
    expect(
      transferFailureKind(
        new Error("WRONGPASS invalid username-password pair"),
      ),
    ).toBe("credentials");
    expect(transferFailureKind(new Error("OOM command not allowed"))).toBe(
      "full",
    );
    expect(
      transferFailureKind(
        new TypeError("fetch failed", {
          cause: new AggregateError([
            Object.assign(new Error("x"), { code: "ECONNREFUSED" }),
          ]),
        }),
      ),
    ).toBe("down");
    expect(
      transferFailureKind(
        new Error("store failed", { cause: transferFailure("protocol") }),
      ),
    ).toBe("protocol");
  });
});
