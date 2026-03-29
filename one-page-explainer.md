# One Page Explainer

RAM0NA is a runtime gate for expensive or risky execution. It accepts only versioned requests that match a frozen schema, activates only with a signed policy bundle, and emits deterministic receipts for every allow or refuse decision.

Proof points
- Signed policy bundle required at startup.
- Version header enforced on `/v1/*` APIs.
- Request, decision, and entry hashes recompute independently.
- Cost totals use bigint micro-USD math.

Buyers care about three outputs
- blocked execution that would have spent money without proof of safety
- receipts that third parties can verify outside the runtime
- prevented cost totals they can aggregate by run and by day
