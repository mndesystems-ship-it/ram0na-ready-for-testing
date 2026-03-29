# RAM0NA Rust Policy Engine

This crate is an isolated experimental policy decision engine for RAM0NA.

Design properties:

- fixed-layout `PolicyInput`
- `u16` numeric/enumerated fields only in the hot path
- compiled rule masks and table lookups
- deterministic lowest-bit priority resolution
- fail-closed default decision when no rule matches
- no string processing, hash maps, or heap allocation during evaluation

Public N-API surface:

- `init_policy(compiled_rules)`
- `evaluate_policy(input) -> 0 | 1`
- `evaluate_policy_direct(compiled_rules, input) -> 0 | 1`

Sentinel and decision constants:

- `any_id() -> 65535`
- `decision_refuse() -> 0`
- `decision_allow() -> 1`

Example Node usage:

```ts
import engine from './index.node';

const ANY = engine.any_id();

engine.init_policy([
  {
    decision: engine.decision_refuse(),
    method_id: 9,
    role_id: ANY,
    path_id: ANY,
    resource_id: ANY,
    port: ANY,
    ip_prefix_id: ANY,
  },
  {
    decision: engine.decision_allow(),
    method_id: 1,
    role_id: 7,
    path_id: 4,
    resource_id: 2,
    port: 443,
    ip_prefix_id: 3,
  },
]);

const decision = engine.evaluate_policy({
  method_id: 1,
  role_id: 7,
  path_id: 4,
  resource_id: 2,
  port: 443,
  ip_prefix_id: 3,
});
```
