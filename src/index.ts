import { buildRuntimeState, createVerifierApp, EvalMode, installShutdownHooks } from "./runtime/verifierApp.js";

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

const evalModeRaw = process.env.RAM0NA_EVAL_MODE;
if (evalModeRaw && evalModeRaw !== "baseline_compiled" && evalModeRaw !== "verifier_compiled") {
  console.error("REFUSAL: RAM0NA_EVAL_MODE invalid");
  process.exit(1);
}
const evalMode: EvalMode = (evalModeRaw as EvalMode | undefined) ?? "baseline_compiled";

const state = buildRuntimeState(policyPath, evalMode);
console.log(JSON.stringify({
  boot_status: state.bootStatus,
  boot_state: state.bootState,
  ready_status: state.readyStatus,
  self_check_pass: state.selfCheck.pass,
  self_check_reason: state.selfCheck.reason,
  mode: state.evalMode,
  policy_hash: state.verifiedPolicyMeta.policyHash,
  policy_version: state.verifiedPolicyMeta.policyVersion,
  trust_root_fingerprint: state.verifiedPolicyMeta.trustRootFingerprint,
  verifier: state.verifierReport,
  activation_code: state.activationCode,
  port,
  pid: process.pid
}));

const app = createVerifierApp(state);
installShutdownHooks(state);

app.listen({ port, host: "0.0.0.0" })
  .then(() => {
    console.log(`RAM0NA runtime listening on :${port}`);
  })
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
