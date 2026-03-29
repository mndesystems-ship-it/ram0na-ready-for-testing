import fs from "node:fs";
import { decodeAuditFrames, parseWireAuditRecord } from "../audit/frame.js";

const path = process.argv[2] || "data/audit.binlog";
const data = Buffer.from(fs.readFileSync(path));
let count = 0;
let errors = 0;
let trailing = 0;

try {
  const parsed = decodeAuditFrames(data);
  trailing = parsed.rest.length;
  for (const p of parsed.frames) {
    try {
      parseWireAuditRecord(Buffer.from(p));
      count += 1;
    } catch {
      errors += 1;
    }
  }
} catch {
  errors += 1;
}

console.log(JSON.stringify({
  file: path,
  bytes: data.length,
  records_valid: count,
  parse_errors: errors,
  trailing_bytes: trailing
}, null, 2));
