import { parentPort } from "node:worker_threads";
import { signDecision } from "./sign.js";

type SignReq = {
  id: number;
  input: {
    entry_hash: string;
  };
};

if (!parentPort) {
  process.exit(1);
}

parentPort.on("message", (msg: SignReq) => {
  try {
    const signed = signDecision(msg.input);
    parentPort!.postMessage({ id: msg.id, ok: true, signed });
  } catch (err) {
    parentPort!.postMessage({ id: msg.id, ok: false, error: (err as Error).message });
  }
});
