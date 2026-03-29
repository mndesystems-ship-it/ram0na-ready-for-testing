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

const state = buildRuntimeState(policyPath, "verifier_compiled");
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
    console.log(`RAM0NA verifier runtime listening on :${port}`);
  })
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
