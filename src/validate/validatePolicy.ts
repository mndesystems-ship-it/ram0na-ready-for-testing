import { readFileSync } from "node:fs";
import { ajv } from "./ajv.js";

const schema = JSON.parse(
  readFileSync(
    new URL("../schemas/ram0na-policy.schema.json", import.meta.url),
    "utf8"
  )
);

const validate = ajv.compile(schema);

export function validateRam0naPolicy(input: unknown) {
  const ok = validate(input);
  if (ok) return { ok: true };

  return {
    ok: false,
    code: "ERR_POLICY_SCHEMA",
    details: ajv.errorsText(validate.errors ?? [])
  };
}
