const fs = require("fs");
const path = require("path");

function readJson(p) {
  return JSON.parse(fs.readFileSync(p, "utf8"));
}

function dollars(n) {
  return Math.round(n * 100) / 100;
}

const policy = readJson(path.join("decisions", "policy_snapshot.json"));
const rates = policy.rules.cost_model.usd_per_gpu_hour;

const dir = "decisions";
const files = fs.readdirSync(dir).filter(f => f.endsWith(".json") && f !== "policy_snapshot.json");

let prevented = 0;
let approved = 0;

const byReason = {};
const byPrincipal = {};

for (const f of files) {
  const p = path.join(dir, f);
  const d = readJson(p);

  if (!d || d.ok !== true) continue;

  // You need the original request to compute costs accurately.
  // If your server does not echo the request, compute from your request files instead.
  // For now, we use the signed token fields + assume you kept the request JSON next to the decision.
  const reqFile = f.replace(/^dec_/, "req_").replace(/\.json$/, ".json");
  const reqPath = path.join(dir, reqFile);

  if (!fs.existsSync(reqPath)) {
    console.warn(`Missing request for ${f}. Expected: ${reqPath}`);
    continue;
  }

  const req = readJson(reqPath);

  const gpuType = req.payload.resources.gpu;
  const gpuCount = req.payload.resources.gpu_count ?? 0;
  const maxRuntimeMin = req.payload.limits.max_runtime_minutes;

  const rate = rates[gpuType];
  if (typeof rate !== "number") {
    console.warn(`No rate for gpu type '${gpuType}' (file ${reqFile})`);
    continue;
  }

  const gpuHours = maxRuntimeMin / 60.0;
  const expected = gpuCount * gpuHours * rate;

  const principal = req.submitter?.principal || "unknown";
  const reason = d.reason || (d.allow ? "ALLOW" : "REFUSE");

  if (d.allow === true) approved += expected;
  else prevented += expected;

  byReason[reason] = (byReason[reason] || 0) + expected;
  byPrincipal[principal] = (byPrincipal[principal] || 0) + expected;
}

console.log("=== RAM0NA SAVINGS (CONSERVATIVE UPPER-BOUND) ===");
console.log("Policy version:", policy.version);
console.log("Prevented spend (REFUSE): $", dollars(prevented));
console.log("Approved spend (ALLOW):   $", dollars(approved));
console.log("Attempted spend total:    $", dollars(prevented + approved));

console.log("\nBy reason:");
for (const [k, v] of Object.entries(byReason).sort((a,b) => b[1]-a[1])) {
  console.log(`  ${k}: $${dollars(v)}`);
}

console.log("\nBy submitter principal:");
for (const [k, v] of Object.entries(byPrincipal).sort((a,b) => b[1]-a[1])) {
  console.log(`  ${k}: $${dollars(v)}`);
}
