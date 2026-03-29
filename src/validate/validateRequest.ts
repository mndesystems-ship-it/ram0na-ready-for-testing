import { readFileSync } from "node:fs";
import { ErrorObject } from "ajv";
import { ajv } from "./ajv.js";
import { ReceiptReasonCode, normalizeRequestSchemaReason } from "../runtime/reasonCodes.js";

const schema = JSON.parse(
  readFileSync(
    new URL("../schemas/ram0na-request.schema.json", import.meta.url),
    "utf8"
  )
);

const validate = ajv.compile(schema);

function firstError(errors: ErrorObject[] | null | undefined): ErrorObject | undefined {
  if (!errors || errors.length === 0) {
    return undefined;
  }
  return errors[0];
}

export function validateRam0naRequest(input: unknown):
  | { ok: true }
  | { ok: false; code: ReceiptReasonCode } {
  const ok = validate(input);
  if (ok) {
    return { ok: true };
  }

  return {
    ok: false,
    code: normalizeRequestSchemaReason(firstError(validate.errors)?.keyword)
  };
}
