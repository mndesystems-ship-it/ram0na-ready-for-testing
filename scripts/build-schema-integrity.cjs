const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const requestSchemaSrc = path.resolve("src/schemas/ram0na-request.schema.json");
const policySchemaSrc = path.resolve("src/schemas/ram0na-policy.schema.json");
const distSchemasDir = path.resolve("dist/schemas");
const requestSchemaDist = path.join(distSchemasDir, "ram0na-request.schema.json");
const policySchemaDist = path.join(distSchemasDir, "ram0na-policy.schema.json");
const manifestPath = path.join(distSchemasDir, "schema-manifest.json");

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function copySchema(srcPath, destPath) {
  if (!fs.existsSync(srcPath)) {
    throw new Error(`Missing source schema: ${srcPath}`);
  }
  const srcBytes = fs.readFileSync(srcPath);
  JSON.parse(srcBytes.toString("utf8"));
  fs.writeFileSync(destPath, srcBytes);
  const distBytes = fs.readFileSync(destPath);
  const srcHash = sha256Hex(srcBytes);
  const distHash = sha256Hex(distBytes);
  if (srcHash !== distHash) {
    throw new Error(`Schema hash mismatch after copy: ${path.basename(srcPath)}`);
  }
  return srcHash;
}

fs.mkdirSync(distSchemasDir, { recursive: true });
const requestHash = copySchema(requestSchemaSrc, requestSchemaDist);
copySchema(policySchemaSrc, policySchemaDist);

const manifest = {
  schema_file: "ram0na-request.schema.json",
  schema_sha256: requestHash
};

const manifestJson = `{"schema_file":"${manifest.schema_file}","schema_sha256":"${manifest.schema_sha256}"}\n`;
fs.writeFileSync(manifestPath, manifestJson, "utf8");
console.log(`SCHEMA_SHA256=${requestHash}`);
