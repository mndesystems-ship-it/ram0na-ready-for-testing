import cluster from "node:cluster";
import os from "node:os";
import process from "node:process";
import { buildRuntimeState, createVerifierApp, installShutdownHooks } from "../runtime/verifierApp.js";

const portRaw = process.env.PORT;
if (!portRaw) {
  console.error("REFUSAL: PORT not explicitly defined");
  process.exit(1);
}
const port = Number(portRaw);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error("REFUSAL: PORT invalid");
  process.exit(1);
}

const policyPath = process.env.POLICY_PATH;
if (!policyPath) {
  console.error("REFUSAL: POLICY_PATH_NOT_DEFINED");
  process.exit(1);
}

const logicalCpus = os.cpus().length;
const defaultWorkers = Math.max(1, Math.floor(logicalCpus / 2));
const workerCount = Number(process.env.RAM0NA_WORKERS || defaultWorkers);
const nodeId = process.env.RAM0NA_NODE_ID || os.hostname();
const epochId = process.env.RAM0NA_EPOCH_ID || `${Date.now()}`;

if (cluster.isPrimary) {
  console.log(JSON.stringify({
    mode: "POLICY_VERIFIER_CLUSTER",
    primary_pid: process.pid,
    worker_count: workerCount,
    logical_cpus: logicalCpus,
    default_workers: defaultWorkers,
    node_id: nodeId,
    epoch_id: epochId,
    port
  }));

  for (let i = 0; i < workerCount; i += 1) {
    cluster.fork({
      RAM0NA_NODE_ID: nodeId,
      RAM0NA_EPOCH_ID: epochId,
      RAM0NA_WORKER_ID: `${i + 1}`
    });
  }

  cluster.on("exit", (worker, code, signal) => {
    console.error(`WORKER_EXIT pid=${worker.process.pid} code=${code} signal=${signal}`);
    cluster.fork({
      RAM0NA_NODE_ID: nodeId,
      RAM0NA_EPOCH_ID: epochId,
      RAM0NA_WORKER_ID: `${worker.id}`
    });
  });
} else {
  const state = buildRuntimeState(policyPath, "verifier_compiled");
  const app = createVerifierApp(state);
  installShutdownHooks(state);

  app.listen({ port, host: "0.0.0.0" })
    .then(() => {
      console.log(JSON.stringify({
        worker_pid: process.pid,
        worker_id: process.env.RAM0NA_WORKER_ID || "unknown",
        mode: "POLICY_VERIFIER_CLUSTER_WORKER",
        port,
        verifier: state.verifierReport
      }));
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
