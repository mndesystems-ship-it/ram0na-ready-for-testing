import { mkdirSync, writeFileSync, existsSync } from "node:fs";
import { createHash, generateKeyPairSync } from "node:crypto";

const DIR = "data/keys";
const PRIV = `${DIR}/ed25519-private.pem`;
const PUB = `${DIR}/ed25519-public.pem`;
const KID = `${DIR}/key_id.txt`;

function sha256Hex(s: string) {
  return createHash("sha256").update(s).digest("hex");
}

mkdirSync(DIR, { recursive: true });

if (existsSync(PRIV) || existsSync(PUB)) {
  console.error("Refusing to overwrite existing keys in data/keys/");
  process.exit(2);
}

const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" }
});

writeFileSync(PRIV, privateKey, { encoding: "utf8" });
writeFileSync(PUB, publicKey, { encoding: "utf8" });

const keyId = "sha256:" + sha256Hex(publicKey);
writeFileSync(KID, keyId + "\n", { encoding: "utf8" });

console.log("OK");
console.log("Public key:", PUB);
console.log("Private key:", PRIV);
console.log("Key ID:", keyId);
