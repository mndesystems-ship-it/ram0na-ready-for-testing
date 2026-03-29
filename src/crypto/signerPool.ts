import { Worker } from "node:worker_threads";
import os from "node:os";
import { fileURLToPath } from "node:url";
import type { SignedToken } from "./sign.js";

type SignInput = {
  entry_hash: string;
};

type PendingJob = {
  resolve: (v: SignedToken) => void;
  reject: (e: Error) => void;
};

type SignerPoolOptions = {
  workers?: number;
  maxQueue?: number;
};

export class SignerPool {
  private workers: Worker[] = [];
  private rr = 0;
  private nextId = 1;
  private pending = new Map<number, PendingJob>();
  private _healthy = true;
  private closing = false;
  private readonly maxQueue: number;

  constructor(opts: SignerPoolOptions = {}) {
    const cpu = os.cpus().length;
    const workerCount = opts.workers ?? Math.max(1, Math.min(Math.floor(cpu / 2), 4));
    this.maxQueue = opts.maxQueue ?? Number(process.env.RAM0NA_SIGNER_QUEUE_MAX || 20000);

    const workerScript = fileURLToPath(new URL("./signerWorker.js", import.meta.url));
    for (let i = 0; i < workerCount; i += 1) {
      const w = new Worker(workerScript);
      w.on("message", (msg: any) => {
        const job = this.pending.get(msg.id);
        if (!job) return;
        this.pending.delete(msg.id);
        if (msg.ok) {
          job.resolve(msg.signed as SignedToken);
        } else {
          job.reject(new Error(msg.error || "SIGNER_WORKER_FAILED"));
        }
      });
      w.on("error", (err) => {
        if (this.closing) {
          return;
        }
        this._healthy = false;
        console.error("SIGNER_WORKER_ERROR", (err as Error).message);
      });
      w.on("exit", (code) => {
        if (this.closing) {
          return;
        }
        if (code !== 0) {
          this._healthy = false;
          console.error("SIGNER_WORKER_EXIT", code);
        }
      });
      this.workers.push(w);
    }
  }

  getState() {
    return {
      healthy: this._healthy,
      workers: this.workers.length,
      queueDepth: this.pending.size,
      queueCapacity: this.maxQueue
    };
  }

  async sign(input: SignInput): Promise<SignedToken> {
    if (!this._healthy || this.workers.length === 0) {
      throw new Error("SIGNER_UNAVAILABLE");
    }
    if (this.pending.size >= this.maxQueue) {
      throw new Error("SIGNER_QUEUE_FULL");
    }

    const id = this.nextId++;
    const worker = this.workers[this.rr % this.workers.length];
    this.rr += 1;

    return new Promise<SignedToken>((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      try {
        worker.postMessage({ id, input });
      } catch (err) {
        this.pending.delete(id);
        reject(err as Error);
      }
    });
  }

  async close() {
    this.closing = true;
    await Promise.all(this.workers.map((w) => w.terminate()));
    this.workers = [];
  }
}
