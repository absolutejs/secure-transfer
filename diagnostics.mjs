// Static checks only. Never evaluate caller expressions or report option values.
const targets = [
  {
    name: "createSecureTransferClient",
    from: "@absolutejs/secure-transfer",
    fields: { now: "function", transferIdFactory: "function" },
  },
];
function inspectSecureTransfer(review, { absent, unknown }) {
  const { call, errors, pending } = review;
  const target = targets.find(
    (entry) => entry.name === call.name && entry.from === call.from,
  );
  for (const [key, kind] of Object.entries(target.fields)) {
    const field = call.argumentField?.(0, key);
    if (!field || field.literal === absent) {
      continue;
    }
    const { literal: value, callback } = field;
    if (value === unknown && callback === unknown) {
      pending.add(key);
      continue;
    }
    const valid = Array.isArray(kind)
      ? kind.includes(value)
      : kind === "function"
        ? callback === true
        : typeof value === kind;
    if (!valid) {
      errors.add(
        "Set " +
          key +
          " to " +
          (Array.isArray(kind) ? "one of " + kind.join(", ") : "a " + kind),
      );
      continue;
    }
  }
  if (call.objectLiteral?.("$self"))
    for (const field of [
      "access",
      "cryptoProvider",
      "policy",
      "store",
      "revocations",
    ])
      review.required(field);
  if (call.invalidOptions)
    review.errors.add("Supply secure transfer client options");
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "secure-transfer diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspectSecureTransfer);
  },
};
