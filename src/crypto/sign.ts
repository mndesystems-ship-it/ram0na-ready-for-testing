import { readFileSync, existsSync } from "node:fs";
import { createHash, sign, verify, createPrivateKey, createPublicKey, KeyObject } from "node:crypto";

const PRIV = "data/keys/ed25519-private.pem";
const PUB  = "data/keys/ed25519-public.pem";
const KID  = "data/keys/key_id.txt";

function stable(v: any): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(stable).join(",") + "]";
  return (
    "{" +
    Object.keys(v)
      .sort()
      .map(k => JSON.stringify(k) + ":" + stable(v[k]))
      .join(",") +
    "}"
  );
}

function sha256Hex(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

export type SignedToken = {
  token: {
    v: "ram0na-entry-1";
    key_id: string;
    entry_hash: string;
  };
  signature: {
    alg: "ed25519";
    sig_b64: string;
    payload_sha256: string;
  };
};

type SigningMaterial = {
  keyId: string;
  privateKey: KeyObject;
  publicKey: KeyObject;
};

let cachedMaterial: SigningMaterial | null = null;

function loadSigningMaterial(): SigningMaterial {
  if (cachedMaterial) return cachedMaterial;

  if (!existsSync(PRIV) || !existsSync(PUB) || !existsSync(KID)) {
    throw new Error("SIGNING_KEYS_MISSING: run `npm run keygen`");
  }

  const keyId = readFileSync(KID, "utf8").trim();
  if (!keyId.startsWith("sha256:")) {
    throw new Error("INVALID_KEY_ID");
  }

  cachedMaterial = {
    keyId,
    privateKey: createPrivateKey(readFileSync(PRIV, "utf8")),
    publicKey: createPublicKey(readFileSync(PUB, "utf8"))
  };

  return cachedMaterial;
}

export function requireSigningMaterial(): { keyId: string } {
  const material = loadSigningMaterial();
  return { keyId: material.keyId };
}

export function signDecision(input: {
  entry_hash: string;
}): SignedToken {
  const material = loadSigningMaterial();

  const token: SignedToken["token"] = {
    v: "ram0na-entry-1",
    key_id: material.keyId,
    entry_hash: input.entry_hash
  };

  const payload = stable(token);
  const payloadSha = "sha256:" + sha256Hex(payload);
  const sig = sign(null, Buffer.from(payload), material.privateKey);

  return {
    token,
    signature: {
      alg: "ed25519",
      sig_b64: sig.toString("base64"),
      payload_sha256: payloadSha
    }
  };
}

export function verifySignedToken(st: SignedToken): boolean {
  const material = loadSigningMaterial();
  const payload = stable(st.token);
  const sig = Buffer.from(st.signature.sig_b64, "base64");

  return verify(null, Buffer.from(payload), material.publicKey, sig);
}
