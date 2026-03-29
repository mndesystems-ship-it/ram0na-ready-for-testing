# Case Study

Scenario
- GPU job guard on high-cost training requests.

Current repo status
- The runtime already computes `prevented_cost_usd` deterministically per rejected decision.
- A real workload replay with before/after numbers has not yet been captured in this workspace.

Launch blocker
- The minimum launch bar is not met until one production-like workload is run and the prevented cost is captured from receipts or audit logs.

Required evidence
- workload description
- request volume
- allowed spend
- prevented spend
- net delta before vs after RAM0NA
