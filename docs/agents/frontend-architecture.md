# Frontend Architecture

Web-first frontend, thin Tauri desktop adapter.

Use Node.js 24.x for frontend installs, tests and builds, matching apps/web/package.json and all CI Node steps. The patched Scalar reference dependency tree requires newer Node releases; use the declared/tested runtime rather than ignoring engine warnings. Vitest 4.1.12 is pinned for the security fixes; the Vite 7 configuration and existing test contracts remain in place.

## Goals

- Keep the core Bitcoin protocol implementation in Rust
- Reuse the same page structure across desktop and future web deployment
- Prevent the frontend from depending directly on Tauri runtime APIs
- Keep single-peer workflows aligned with shared Rust client flows; grow browser-safe analytics through HTTP API

## Visual Direction

- [BNDD-0017](../design_docs/BNDD-0017/BNDD-0017.md) governs the incremental refactor. Network Analytics, sidebar, header, Status, Crawler Runs, Risk library/article, API/Agent Guide, Connection, Peer Tools (UI-11 round 4) and Chain Height (UI-12 round 1) are approved references. Block Explorer (UI-13 round 1) is also approved, with independent lookup/download forms, standard HTML hash constraints, shared waiting effects and inline errors. All four peer pages use the approved shared-log theme. Native requests and file writes stay behind the adapter boundary. Use the [design conventions](./frontend-design-system.md); remaining interfaces await their own human review before migration. The final activation shine (UI-16, `2330d51`) is approved; its native click capture stays at the App boundary and introduces no domain behavior. UI-15 rounds 1 and 2 are approved (`77beab7` for the integration); CountryGlobe uses its [generic geographic scene](../design_docs/BNDD-0017/renderer-evaluation.md) with outstanding physical GPU/browser/WebView verification recorded separately. Rendering imports no API DTO/client or Tauri API; analytics and replay remain in their existing adapters.

- Keep the black / carbon base with restrained Bitcoin-gold highlights
- Prefer a retro instrument-panel or terminal-console feel over a generic SaaS dashboard
- Use mono-forward typography, compact labels, and strong information hierarchy
- Favor open sections and quiet separators; keep the retro identity in pixel typography, icons and restrained game-style controls
- Avoid novelty effects that reduce readability or feel theatrical
- Preserve the same visual discipline on desktop and web builds
- Preserve shared shell hover behavior when fixing isolated visual artifacts; prefer targeted overflow, scrollbar, or stacking fixes before changing button color states
- Sidebar collapsed tooltips intentionally overflow horizontally, while `sidebar-scrollbar` hides the horizontal scrollbar artifact that can appear above the footer during hover

## shadcn Workflow

1. Look for a relevant shadcn block first
2. Adapt that block to the repository's visual direction and feature needs
3. Drop to lower-level shadcn primitives only when no suitable block exists or the block is materially heavier than the interface needs

- Use blocks first for sidebars, app shells, headers, menus, settings/profile chrome, and other common product frames
- Keep adapted blocks clean by removing extra marketing copy, oversized panels, or dashboard filler
- Do not rebuild a known shadcn block pattern from scratch unless there is a clear functional reason

## Analytics UI Rules

- Keep analytics pages focused on one primary story: score-first network risk, ASN concentration, or verification outcomes
- Keep run and page status summaries compact in `SectionHeading.actions` when the main content is already visible
- Avoid repeating the same run context in large boxes below the heading if the header row already carries it
- Treat `Latest Snapshot` as the primary crawler-facing entry point for hosted demo builds
- Treat `Network Analytics` overview as the public product home page and keep `Crawler Runs` as the inspection page
- Treat `Network Risk API` as a mocked commercial preview until a real browser-safe API product exists
- Keep the public home globe-first: snapshot hero first, compact `Risk Brief` second, and full-width `Risk Drivers` beneath the hero row
- On narrow screens keep the snapshot hero first and the `Risk Brief` second; do not flip that order just to preserve desktop composition
- Keep `Risk Drivers` product-facing and evidence-oriented; do not reuse crawler-internal checkpoint rails on the public home
- Prefer derived signals computed from current API over decorative KPI filler
- Prefer lightweight custom charts over dependencies for simple comparative views
- Do not auto-scan all `last-run/nodes` pages from dashboards; request a modest first page only when node inventory is visible
- Historical aggregate calls must include explicit `start` and `end` bounds instead of relying on all-history reads

## High-Level Shape

```text
crates/btc-network/     Rust protocol/session core
apps/cli/               CLI orchestration
apps/crawler/           Crawler orchestration

apps/web/               Primary React frontend
  src/app/              App shell and page registry
  src/components/ui/    Shared UI primitives and sidebar shell pieces
  src/components/rendering/  Lazy generic GPU scene, camera and render lifecycle
  src/pages/            Page-level screens
  src/lib/api/          App-facing client boundary

apps/desktop/           Tauri shell
  src-tauri/            Native commands and desktop bridge
```

## Boundary Rule

The UI must depend on a frontend-facing client interface, not on Tauri imports and not on CLI binaries.

```text
React page -> shared UI/components -> api client interface -> adapter implementation
```

Examples:

- Desktop: `tauri-client.ts` calls native commands exposed by Tauri
- Web: `web-client.ts` uses the HTTP analytics helper for crawler analytics by default, can switch to deterministic analytics demo data through `VITE_DEMO_MODE`, and keeps placeholder/mock responses for the remaining single-peer flows that still lack a browser-safe backend

Current real desktop-backed commands:

- `handshake`
- `ping`
- `get_peer_addresses`
- `get_last_block_height`
- `get_block_summary`
- `download_block`

These commands are implemented in the desktop shell and mapped from the shared Rust client workflow layer in `crates/btc-network/src/client/peer.rs`.

## Future educational experiences

BNDD-0017 phase 4 defines placement and boundaries only. Create `src/features/education/` when the first separately approved lesson is implemented; do not create empty directories, a lesson registry or a global store now.

A lesson owns its local state and explicit actions. Start with `useState`; use a pure `useReducer` when several actions affect the same model. Given the same initial state and action sequence, the model must produce the same result. Supply any seed or elapsed-time step explicitly rather than reading randomness, clocks or live clients inside state transitions. Rendering and animation consume model state; an animation finishing does not establish a Bitcoin protocol fact. Test meaningful state transitions independently of the renderer.

Keep protocol parsing and authoritative validation in Rust, transport and API calls behind `lib/api/`, and observed aggregate orchestration in analytics. Reuse neutral UI, visualization and rendering components for presentation. A lesson model must not import live analytics clients, Tauri APIs or protocol parsers. An explicit setup adapter may pass a bounded immutable snapshot into a simulation; simulated outcomes must never update observed analytics or invoke peer actions implicitly.

Use `DataProvenance kind="simulation"` visibly beside the experience, including when seeded from observed aggregates. Explain what is illustrative, what the inputs represent and which outcomes are simulated. Keep demo replay, simulation and observed measurements distinct. Shared country/ASN, discovery and co-occurrence do not prove peer connections; observed edges require a real observation contract with source/time bounds. Provide readable state/step descriptions, native keyboard controls and a reduced-motion presentation alongside any scene.

Start fixed sequences and small diagrams with existing HTML/SVG and CSS. Consider Motion only when an approved lesson needs coordinated transitions that existing CSS cannot maintain simply. Consider React Flow only for a concrete interaction requiring a navigable or editable node/edge diagram beyond a small fixed sequence. Before adding either, inspect the dependency, obtain installation authorization and compare payload, accessibility and interaction costs against the implemented workload. Neither dependency is installed for these conventions.

Handshake lessons, propagation simulations, challenges, achievements and richer retro block-chain exploration remain separate future work with their own design and human feedback checkpoints. These conventions authorize no lesson UI or dependency installation.

## Initial Pages

These pages map directly to the current CLI commands in `apps/cli/src/main.rs`.

### Connection

- Node input (`host:port`)
- Handshake action
- Peer version response summary
- Session event log

### Peer Tools

- `ping`
- `get-addr`
- Address list display

### Chain Height

- `last-block-header`
- Height summary
- Best-block hash and sync timing

### Block Explorer

- `get-block --hash`
- `download-block --hash`
- Header summary
- Transaction count
- Output file path for block record writes

## Current Implementation State

Already in place:

- shared Rust handshake flow extracted into `crates/btc-network/src/client/peer.rs`
- shared Rust ping flow extracted into `crates/btc-network/src/client/peer.rs`
- shared Rust peer address flow extracted into `crates/btc-network/src/client/peer.rs`
- shared Rust last-block-height flow extracted into `crates/btc-network/src/client/peer.rs`
- shared Rust block summary and download flows extracted into `crates/btc-network/src/client/peer.rs`
- Tauri desktop commands wired for handshake, ping, peer addresses, chain height, block summary, and block download
- runtime selection between `web-client` and `tauri-client`
- shared HTTP analytics helper used by both runtime adapters for crawler run and ASN reads
- browser-safe Rust API app under `apps/api/` for public crawler analytics reads
- analytics-first pages for `Crawler Runs` and `Network Analytics`
- curated `Status` page at `/status` backed by `GET /api/nodes/status`
- mocked `Network Risk API` landing page for commercial positioning in web builds only
- global header `Latest Snapshot` entry point; approved UI-14 overlay uses a native modal dialog with open replay content, bounded scrolling, explicit provenance and keyboard/backdrop dismissal, preserving existing data reads and replay state
- hosted snapshot replay state persisted in local storage so short reloads stay stable while longer absences can restart a fresh live cycle
- score-first `Network Analytics` landing page with derived network-risk signals built from the current read-only contract
- globe-first `Network Analytics` home composition with compact `Risk Brief` and a full-width `Risk Drivers` strip beneath the hero row
- compact home `Status` section that links to the full curated status page
- compact analytics header stats aligned with page refresh actions instead of large summary grids
- lightweight ASN concentration and verification charts built directly from the current analytics API shape
- home-page API area links to the OpenAPI reference and an in-app `Agent Guide` view under API center navigation, not a sidebar item; normal builds load API-hosted `/agents.md`, while demo mode renders the bundled `src` symlink to the API guide without calling the API
- `Risk` is a primary sidebar destination and owns the growable evidence-topic library; do not hide new risk topics under the `Network Analytics` overview
- `Network Analytics` owns snapshot analytics and exposes `Status` and `Crawler Runs` through its header sub-navigation instead of sidebar entries
- `apps/web/src/lib/api/api-agents.md` is intentionally a symlink to `apps/api/src/docs/agents.md`; keep the API guide as the maintained source
- render tests for the app shell, sidebar behavior, and current page actions

Still intentionally incomplete:

- browser-safe backend/API for the remaining single-peer web execution
- one-shot `getheaders` UI if that workflow becomes a product need beyond chain height

## Rust Extraction Direction

The shared Rust client workflow layer already covers the current desktop-backed single-peer flows.

As integration grows, keep using the same pattern:

- session behavior in `crates/btc-network/src/session/`
- app-facing workflow extraction in `crates/btc-network/src/client/`
- Tauri commands as thin bridges only
- browser-safe analytics behavior isolated behind the HTTP helper under `apps/web/src/lib/api/`
