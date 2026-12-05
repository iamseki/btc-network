# Design Docs

Opinionated rules for `BNDD` documents in this repository.

## Rules

- Use one directory per design doc.
- Keep one canonical entry file per doc directory: `BNDD-0001/BNDD-0001.md`.
- Update the main doc when the decision changes; do not leave the benchmark or assets as the only source of truth.
- Add a `Contents` section for any doc that is more than a short note.
- If a BNDD has code, scripts, diagrams, or benchmark files, keep them under that BNDD directory instead of the top-level `design_docs/`.
- If a BNDD is large enough to require a phased multi-PR rollout, add a sibling `implementation-plan.md`.
- When a sibling `implementation-plan.md` exists, add a short `Implementation Plan` section in the main BNDD that links to it.
- Keep the BNDD as the canonical design truth and keep `implementation-plan.md` execution-oriented: phases, file targets, done criteria, verification, and explicit constraints for agents.
- For active multi-PR work, include a small progress tracker in `implementation-plan.md` so a new agent can recover state from the repository without chat context.
- Prefer a simple table or checklist with phase, status, last-updated date, branch or PR, and notes.
- Treat the tracker as factual rollout state, not as a second design document.
- Prefer rollout statuses like `pending`, `in_progress`, `reviewing`, `merged`, and `blocked` so repository state reflects whether work is still being implemented or is already on a PR.
- Use `implementation-plan.md` when the work crosses multiple crates or apps, introduces multiple infrastructure adapters, or is too large to execute safely from the BNDD text alone.
- Keep the status in this index aligned with the `Status` field in the BNDD header table.

## Status

Use only the canonical status values below.

| Status | Description |
| --- | --- |
| `proposed` | The decision is still being evaluated and is not yet the settled repository direction. |
| `accepted` | The decision has been chosen and should guide implementation. |
| `implemented` | The decision is already reflected in the repository and is implemented in the project. |
| `rejected` | The option or proposal was evaluated and explicitly not adopted. |
| `deprecated` | The document is still useful for historical context, but it should no longer guide new work. |

## Index

| Code | Title | Status | Entry |
| --- | --- | --- | --- |
| `BNDD-0001` | `btc-network` | `implemented` | [BNDD-0001/BNDD-0001.md](./BNDD-0001/BNDD-0001.md) |
| `BNDD-0002` | `Benchmarking analytics storage for crawler observations` | `deprecated` | [BNDD-0002/BNDD-0002.md](./BNDD-0002/BNDD-0002.md) |
| `BNDD-0003` | `Web and future API deployment strategy` | `implemented` | [BNDD-0003/BNDD-0003.md](./BNDD-0003/BNDD-0003.md) |
| `BNDD-0004` | `Agent runtime observability via OpenTelemetry Collector and Langfuse` | `rejected` | [BNDD-0004/BNDD-0004.md](./BNDD-0004/BNDD-0004.md) |
| `BNDD-0005` | `Durable crawler runtime and analytics persistence` | `deprecated` | [BNDD-0005/BNDD-0005.md](./BNDD-0005/BNDD-0005.md) |
| `BNDD-0006` | `Public crawler analytics UI and browser-safe API contract` | `implemented` | [BNDD-0006/BNDD-0006.md](./BNDD-0006/BNDD-0006.md) |
| `BNDD-0007` | `PostgreSQL as the default crawler persistence backend` | `implemented` | [BNDD-0007/BNDD-0007.md](./BNDD-0007/BNDD-0007.md) |
| `BNDD-0008` | `Minimal durable crawler recovery state` | `deprecated` | [BNDD-0008/BNDD-0008.md](./BNDD-0008/BNDD-0008.md) |
| `BNDD-0009` | `Outbound connection admission control and runtime pressure telemetry` | `implemented` | [BNDD-0009/BNDD-0009.md](./BNDD-0009/BNDD-0009.md) |
| `BNDD-0010` | `Optional Tor reachability layer for crawler observations` | `implemented` | [BNDD-0010/BNDD-0010.md](./BNDD-0010/BNDD-0010.md) |
| `BNDD-0011` | `AWS split-VM API, PostgreSQL, and edge deployment strategy` | `accepted` | [BNDD-0011/BNDD-0011.md](./BNDD-0011/BNDD-0011.md) |
| `BNDD-0012` | `Unreachable-node exclusion and recovery crawler path` | `implemented` | [BNDD-0012/BNDD-0012.md](./BNDD-0012/BNDD-0012.md) |
| `BNDD-0013` | `Curated Bitcoin node status page` | `implemented` | [BNDD-0013/BNDD-0013.md](./BNDD-0013/BNDD-0013.md) |
| `BNDD-0014` | `Agent-first API guide` | `accepted` | [BNDD-0014/BNDD-0014.md](./BNDD-0014/BNDD-0014.md) |
| `BNDD-0015` | `Bounded scans and targeted keyset pagination` | `implemented` | [BNDD-0015/BNDD-0015.md](./BNDD-0015/BNDD-0015.md) |
| `BNDD-0016` | `Sybil-oriented crawler metrics` | `implemented` | [BNDD-0016/BNDD-0016.md](./BNDD-0016/BNDD-0016.md) |
| `BNDD-0017` | `Retro observatory frontend foundations` | `accepted` | [BNDD-0017/BNDD-0017.md](./BNDD-0017/BNDD-0017.md) |
