# Cost Examples

Example 1: single A100 training request
- GPU: 1 x A100 for 30 minutes at $4.00/hr = $2.000000
- CPU: 4 cores for 30 minutes at $0.25/hr = $0.500000
- RAM: 16 GB for 30 minutes at $0.05/hr = $0.400000
- Parallelism: 1
- Total: $2.900000

Example 2: refused duplicate burst with parallelism 2
- Same per-replica subtotal: $2.900000
- Parallelism multiplier: 2
- Total prevented cost: $5.800000

Calculation rules
- Convert rates to bigint micro-USD.
- Multiply using integers only.
- Round half up only at rate-to-micro conversion and minute-to-hour division boundaries.
- Derive `allowed_cost_usd` only for ALLOW receipts and `prevented_cost_usd` only for REJECT receipts.
