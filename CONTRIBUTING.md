# Contributing

## Setup
1. Use Node.js 20+.
2. Install dependencies and run checks:
```powershell
npm install
npm run build
npm test
```

## Change expectations
- Preserve deterministic behavior and fail-closed semantics.
- Add/update tests for behavior changes.
- Update docs and schemas together when contracts change.
