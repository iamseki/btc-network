# UI-15 renderer evaluation

Date: 2026-12-06. Status: isolated R3F prototype approved; application integration approved (`77beab7`). UI-14 round 2 (`e41c30e`) is approved. The owner approved the prototype and said “looks good, go ahead” on 2026-12-06; the owner explicitly approved the integrated result on 2026-12-06 with “approved”. UI-16 remains pending.

## Findings and decision gate

The approved prototype is integrated through the existing CountryGlobe adapter; the historical comparison below records the evidence preceding that decision. The current application is bounded to 32 country aggregates, so thousands of per-node markers are a future synthetic workload, not today's observed data contract. No real node coordinates or peer edges are available through this view.

The baseline reveals a concrete lifecycle problem: rendering continues when a country is pinned, when the globe is offscreen, and with reduced motion enabled. These are measurable targets for a comparison. They do not establish that R3F is faster: the current library also exposes pause/resume and renderer controls, so a small lifecycle fix remains a credible alternative to migration. The candidate results below support a visual review and demonstrate idle savings, but do not establish physical-GPU acceptance or justify automatic production adoption.

## Versions at the isolated comparison checkpoint

| Package | Installed web version | Isolated experiment |
| --- | --- | --- |
| React / React DOM | 19.2.4 / 19.2.4 | Same versions |
| react-globe.gl | 2.37.1 | Current baseline only |
| globe.gl / three-globe | 2.45.3 / 2.45.2 | Current baseline only |
| Three.js | 0.184.0, transitive | 0.184.0, explicit |
| @react-three/fiber | Absent | 9.8.2 |
| @types/three | Absent | 0.184.1, matching Three's release line |
| Drei | Absent | Omit initially; use Three's OrbitControls |

Verified the installed manifests, published version metadata and official guidance. [Fiber documentation](https://r3f.docs.pmnd.rs/getting-started/introduction) pairs Fiber 9 with React 19. [Fiber 9.8.2 metadata](https://registry.npmjs.org/@react-three/fiber/9.8.2) permits React/React DOM >=19 and <19.4 and Three >=0.156; native/Expo peers are optional. Root metadata contains an ordinary prebuild copy step, with no root install hook; no lifecycle script is to be executed. The resolved experiment tree was inspected before installation, as recorded below.

Round 1 installation scope was: an ignored `artifacts/BNDD-0017/ui15-r3f/` workspace, with exact React 19.2.4, React DOM 19.2.4, Three 0.184.0, Fiber 9.8.2 and Three types 0.184.1, lifecycle scripts disabled. Do not modify the production package manifest/lockfile or replace the globe during the experiment. The owner explicitly approved this isolated installation on 2026-12-06, with lifecycle scripts disabled. All 25 resolved package records used the expected npm registry, had integrity hashes and declared no install hooks. Installation used npm ci with lifecycle scripts disabled; npm audit reported zero vulnerabilities. Production manifests and lockfiles stayed unchanged during round 1; the later authorized promotion is recorded under Application integration.

## Current-renderer measurements

Used the actual CountryGlobe source in an isolated production build with synthetic counts for 32 supported country anchors, full population, local Earth texture and its existing controls/DOM markers. No API calls or server were used; browser requests were fulfilled directly from built files. Test controls mount/unmount the globe without changing product code.

Environment: Linux x86_64, headless Chromium 156.0.8078.4, WebGL 2, ANGLE Vulkan SwiftShader software renderer. Viewports were 1440x1000 at DPR 1 and 390x1000 at DPR 2; each ran normal and reduced motion sequentially. Drawing buffers were 928x544 and 1104x986 respectively. Phone dimensions/touch were emulated on the same host, not measured on a physical phone.

Each row below uses one approximately two-second window after warm-up. Frame interval is the median/p95 interval between instrumented WebGL clear calls, a CPU submission cadence proxy, not a GPU timer or a latency/energy measurement. Each observed frame submitted two draw calls; HTML labels do not count as WebGL draw calls. Pinned samples start after the existing camera/rotation transitions settle.

| Viewport / DPR | Reduced motion | State | Median interval ms | p95 interval ms | Clears / draws |
| --- | --- | --- | --- | --- | --- |
| 1440 / 1 | No | Rotating | 16.7 | 16.9 | 121 / 242 |
| 1440 / 1 | No | Pinned | 16.7 | 16.8 | 121 / 242 |
| 1440 / 1 | No | Offscreen | 16.7 | 16.9 | 121 / 242 |
| 1440 / 1 | Yes | Rotating | 16.7 | 16.9 | 121 / 242 |
| 1440 / 1 | Yes | Pinned | 16.7 | 16.9 | 121 / 242 |
| 1440 / 1 | Yes | Offscreen | 16.7 | 17.0 | 120 / 240 |
| 390 / 2 | No | Rotating | 20.6 | 24.0 | 96 / 192 |
| 390 / 2 | No | Pinned | 31.3 | 34.9 | 64 / 128 |
| 390 / 2 | No | Offscreen | 30.2 | 32.9 | 66 / 132 |
| 390 / 2 | Yes | Rotating | 22.2 | 25.7 | 89 / 178 |
| 390 / 2 | Yes | Pinned | 34.3 | 42.2 | 58 / 116 |
| 390 / 2 | Yes | Offscreen | 32.3 | 40.6 | 61 / 122 |

The raw JSON countryMarkers counter counts attached elements matching the old DOM label selector, not input countries: the old renderer has repeated span/button labels and culls back-facing elements; the new labels use a different selector. The input fixture contains 32 supported country aggregates.

All four unmounted samples submitted zero clear/draw calls. Three additional mount/unmount cycles per case left zero canvases. Post-GC JavaScript heap was approximately 10.2–10.3 MB; this is not proof of GPU resource disposal or a memory plateau. No page exceptions occurred.

Inference: continuous rendering and pixel workload deserve attention before adding effects. The phone-sized DPR-2 buffer has roughly twice the desktop buffer's pixels; camera zoom also changes fill workload. These runs do not isolate a causal DPR cost or demonstrate a physical-device performance budget. A new framework or instancing alone would not automatically remove those costs.

Latest unchanged application production output (`ui14-r2-production-build.log`): globe chunk 1,820.36 kB minified / 514.08 kB gzip; largest index chunk 3,283.02 kB / 971.12 kB gzip. The isolated baseline build has different bundling (globe chunk 1,840.38 / 522.05 kB); compare a future isolated candidate against that same harness, not against a different application bundle.

## Candidate results

The isolated scene accepts renderer-neutral marker IDs, labels, coordinates, values and callbacks. Its scene module imports no crawler client, API DTO or Bitcoin parser. A separate fixture adapter uses the same country anchors. It uses one instanced server-rack mesh for 32 countries, a single buffered Points object for synthetic scale, bounded DPR, demand rendering and offscreen/visibility handling. Country labels remain bounded to the 32-aggregate preset; large point clouds do not create per-point React/HTML elements. The owner approved the simple voxel rack appearance at the round 1 checkpoint.

At 32 aggregates, the current globe submits two draw calls per rendered frame plus its DOM/SVG markers. The R3F candidate submits three, including its instanced marker mesh. The counter includes WebGL2 instanced drawing. Its benefit here is reduced idle work and a reusable scene, not fewer draw calls during rotation.

| Case | Current median / p95 ms | R3F median / p95 ms | Current / R3F clear calls in ~2s |
| --- | --- | --- | --- |
| Desktop DPR 1, rotating | 16.7 / 16.9 | 16.7 / 16.9 | 121 / 120 |
| Desktop DPR 1, pinned | 16.7 / 16.8 | No rendering | 121 / 0 |
| Desktop DPR 1, offscreen | 16.7 / 16.9 | No rendering | 121 / 0 |
| Desktop DPR 1, reduced motion | 16.7 / 16.9 | No rendering | 121 / 0 |
| Phone viewport, current DPR 2 / candidate cap 1.5, rotating | 20.6 / 24.0 | 16.7 / 16.8 | 96 / 121 |
| Phone viewport, both DPR 2, rotating | 20.6 / 24.0 | 16.7 / 18.2 | 96 / 120 |

The default phone candidate uses an 828x739 buffer versus the current 1104x986 buffer, so that row includes a pixel-budget change. The additional DPR-2 candidate run matches the 1104x986 buffer. Lighting, rack geometry and marker representation still differ; this is not a controlled claim about framework speed. All candidate pinned/offscreen/unmounted windows, and settled reduced-motion windows, submitted zero clear/draw calls. The original offscreen sample followed pinning; a separate [active-rotation offscreen check](./benchmark/r3f-active-offscreen-2026-12-06.json) independently verified rotating foreground draws dropping to zero after scrolling offscreen at both widths.

The isolated full-scene JavaScript totals are 2,198.28 kB minified / 642.73 kB gzip for the baseline's entry plus lazy globe chunk, versus 1,301.59 / 375.81 kB for the candidate. Both use the same 244.68 kB Earth texture. These compare the two experiments' loaded scene paths, not the production application's initial shell payload. A production version must preserve lazy loading and be rebuilt/rechecked in the real app.

### Synthetic scale

The current production view intentionally caps countries at 32; the larger rows below test the candidate alone, not a migration speedup against an equivalent old 50k-node application. Their Fibonacci-distributed coordinates and values are explicitly synthetic. No node-location or network-topology API was added.

| Synthetic points | Viewport / device DPR / cap | Rotation median / p95 ms | Draw calls per frame | Pointer dispatch median / p95 ms |
| --- | --- | --- | --- | --- |
| 1,000 | 1440 / 1 / 1.5 | 16.7 / 16.9 | 3 | 0.5 / 1.4 |
| 10,000 | 1440 / 1 / 1.5 | 16.7 / 16.9 | 3 | 0.6 / 1.6 |
| 50,000 | 1440 / 1 / 1.5 | 21.3 / 35.0 | 3 | 1.4 / 3.3 |
| 50,000 | 390 / 2 / 1.5 | 23.9 / 34.1 | 3 | 1.6 / 3.1 |

Pointer timings cover 40 synchronous synthetic pointer-event dispatches, including raycasting but excluding paint, event delivery and physical-input latency. They are not end-to-end picking latency. At 50k, the frame-cadence proxy exceeds the proposed 33ms budget in this software setup; do not claim the budget is met. A hardware-GPU/mobile comparison remains necessary.

All candidate presets unmounted with zero remaining canvases and no subsequent submitted draws after the settling window. After three further mount/unmount cycles, JavaScript heap after GC was approximately 7.1–7.3 MB for countries, 9.0 MB for 10k and 15.2–15.3 MB for 50k. The fixture still owns its marker data after scene unmount. These are short-run heap observations, not GPU memory/disposal or long-run leak guarantees.

### Historical feature matrix at the isolated checkpoint

| Feature | Isolated candidate evidence | Production status |
| --- | --- | --- |
| Earth texture and geographic anchors | Same local texture; same representative country anchors | Existing globe unchanged |
| Rotation, zoom and reset | Native controls checked at four widths; pointer drag checked on desktop | Not wired into the app |
| Hover and selection | Mesh/point event handlers; actual rack raycast selection and keyboard shortcuts/data-table selection checked | API/selection adapters remain unchanged |
| Replay population | Five-second fixture replay checked; values drive the neutral marker list | Existing app playback/storage timing remains unchanged; integration pending |
| Preview and resizing | Preview control visibility and 1440/900/390/320 layouts checked without horizontal overflow | Approved overlay remains unchanged |
| Reduced motion and offscreen | Zero settled draws under reduced motion, pinning and offscreen samples | Current production lifecycle still has the measured issue |
| Missing WebGL | Forced unavailable context retains data and keyboard selection | Existing fallback unchanged |
| Context loss | Deliberate WEBGL_lose_context loss/recovery passed in Chromium | Native/WebView behavior unverified |
| Accessible data | Native country/data controls and bounded table; first 100 synthetic rows only | No claim of screen-reader canvas semantics beyond the textual alternative |
| Hidden document and physical GPU | Visibility listener implemented; genuine hidden-tab/hardware behavior not measured | Still required before acceptance |

Browser behavior checks passed at 1440/900/390/320px, with reduced motion at 900/390, a desktop pointer drag/marker pick, simulated context recovery and a separate no-WebGL case. The isolated TypeScript check and production build pass. During round 1, no product source or dependency changed, so the existing 168-test frontend baseline remained applicable; it was not rerun for that experimental workspace.

The round 1 checklist before a production replacement was to obtain visual feedback, wire the real analytics/playback adapter, preserve all current callbacks/storage/fallback semantics, validate target hardware/browser/WebView behavior, preserve asset attribution while moving the texture away from the dependency being removed, and verify production lazy-loaded payload. Then replace the old renderer and remove obsolete globe dependencies together, rather than shipping two renderers indefinitely. The simpler alternative is a separately reviewed lifecycle fix to the existing library.

## Application integration (UI-15 round 2)

The owner's prototype approval authorizes promoting the reviewed scene into the app. CountryGlobe keeps the existing bounded aggregate data, geographic anchors, real replay fraction/speed, node summary and preview contract. The lazy generic scene owns Three/Fiber, instanced rack geometry, camera controls, bounded DPR and resource lifecycle; it imports no API client or Bitcoin data types. No synthetic workload selector or point-cloud fixtures are shipped.

Selected countries remain pinned during replay population and use only returned aggregate counts; refreshed data clears a pin only when the country disappears. Native shortcuts and a full bounded country table remain usable without WebGL. The page explicitly distinguishes aggregate anchors from individual node coordinates/peer links. A loading overlay, renderer error boundary, explicit retry and context-recovery notice cover rendering failures. App pauses the underlying home globe while the snapshot modal is open; the preview renderer is separately mounted and remains read-only.

Promoted exact Fiber 9.8.2 / Three 0.184.0 runtime dependencies and Three types 0.184.1 as a development dependency, preserving React/React DOM 19.2.4. Removed react-globe.gl and its obsolete dependency tree (17 package additions and 41 removals). Six normalized optional bundled-package records belong to the unchanged Tailwind WASM parent and inherit its existing registry/integrity metadata; no additional registry or install hook was introduced. Install scripts were disabled. The retained local Earth texture now lives in src/assets/earth-day.jpg with its upstream MIT notice/source at public/licenses/earth-texture.txt, so removing three-globe does not break the asset.

The full dependency audit reports the same 26 inherited findings before and after (7 low, 6 moderate, 10 high, 3 critical), with no newly vulnerable package. Critical entries are shell-quote, tinypool and vitest. These inherited docs/development-tool findings were not suppressed or fixed as part of the renderer refactor. The isolated renderer dependency audit remains clean. Audit command success is not claimed for the whole app.

Frontend tests pass: 179 tests across 29 files, including real aggregate mapping/capping, replay population, retained selection, preview controls, no-WebGL selection and renderer retry. Production and demo builds pass. The lazy globe chunk is now 943.96 kB minified / 255.17 kB gzip versus 1,820.36 / 514.08 kB before integration (about 50% less compressed JavaScript). The application entry remains 959.96 / 293.98 kB and Scalar reference chunk 3,283.02 / 971.13 kB; existing large-chunk and jsdom chart-size warnings remain. This is a lazy scene reduction, not an equivalent reduction in initial shell payload.

Integrated browser checks passed at 1440/900/390/320px, reduced motion at 900/390, with no horizontal overflow or page exceptions. Verified 44px native zoom/reset controls, keyboard country selection and exact returned counts, offscreen pause/resume, snapshot preview height/dismissal and zero underlying home draws during modal display. Desktop context loss/restoration and a simulated document-visibility signal passed. Missing-WebGL and failed-image cases preserved native country selection; explicit retry recovered successfully, including three additional consecutive fault checks. Retry rebinds the viewport observers to avoid retaining stale offscreen state after error recovery. Pinned samples submitted zero draws. Reduced-motion preview samples submitted two frames for real demo replay data updates; this is bounded data rendering, not idle animation. See [integration results](./benchmark/renderer-integration-2026-12-06.json) and the [browser driver](./benchmark/ui15-integrated-browser.mjs).

Browser verification uses the built demo with the real renderer and existing deterministic API adapter, fulfilling local files directly without a listening server or peer/API traffic. The integrated browser results and driver are preserved alongside the historical benchmarks. Physical GPU/mobile, genuine hidden-tab scheduling and other browser/Tauri WebView acceptance remain unperformed; the earlier software-rendered 50k result still exceeds the proposed frame-time budget. Those workloads are not added to the production view.

The later owner-authorized security remediation updated the application dependency tree and reduced npm audit to zero findings; see the [execution-plan security record](./implementation-plan.md#feedback-record). The 26-finding comparison above remains historical evidence for the renderer-only commit.

## Reproduction and remaining limits

Preserved raw results: [current renderer](./benchmark/renderer-baseline-2026-12-06.json), [R3F countries](./benchmark/r3f-countries-2026-12-06.json), [R3F synthetic scale](./benchmark/r3f-synthetic-2026-12-06.json) and [matching DPR](./benchmark/r3f-dpr2-2026-12-06.json). The [source patch](./benchmark/ui15-renderer-spike.patch) preserves all 19 fixture, scene, config, locked-package and browser-driver files without vendoring dependencies or bundles. Reverse apply-check passed against the measured local sources.

Local ignored evidence: `artifacts/BNDD-0017/ui15-baseline/`, `ui15-baseline.config.mts`, `ui15-baseline.mjs`, `ui15-baseline-build.log`, `ui15-baseline.log` and `ui15-baseline-results.json`. The browser driver reuses the already-installed Playwright from the local SekiLabs workspace; no Playwright package was installed. The harness and R3F candidate are experimental evidence, not part of the shipped frontend.

To reproduce the historical baseline, use an isolated checkout of pre-integration commit `8a64332` and its application dependencies. From that repository root, build with `cd apps/web && node_modules/.bin/vite build --config ../../artifacts/BNDD-0017/ui15-baseline.config.mts`, then run `node artifacts/BNDD-0017/ui15-baseline.mjs`. This serves no listening port. Raw JSON includes the renderer/browser identity, buffer size, sampled draw/clear counts, CDP task/layout/style times and heap counters. No product code changed during that historical baseline experiment.

To rebuild the R3F workspace on this machine, use `apps/web/node_modules/.bin/vite build --config artifacts/BNDD-0017/ui15-r3f.config.mts`. The existing installed packages are isolated under that workspace; its local fixture now references the same retained image in apps/web/src/assets/earth-day.jpg. The archived patch records the original pre-integration asset path. To inspect it interactively, the owner can run `apps/web/node_modules/.bin/vite --config artifacts/BNDD-0017/ui15-r3f.config.mts`; no server was launched by the agent. Its 32/1k/10k/50k choices are test controls, not a proposed product navigation change. On a fresh checkout, apply the source patch first and explicitly authorize dependency installation before running npm ci in the isolated workspace with scripts disabled. Browser drivers assume the already-installed SekiLabs Playwright path documented above.

Not yet measured: an equivalent old-renderer 1k/10k/50k scene, real GPU timing/memory, genuine hidden-tab lifecycle, long-run resource plateaus, end-to-end picking latency, physical mobile input and cross-browser/WebView compatibility. Real typed API/playback wiring is integrated and tested against deterministic browser data; live remote API behavior was not exercised. UI-15 round 1 is approved and round 2 application integration is approved; outstanding device/browser verification remains separate from visual approval. UI-16 and the richer block-chain visualization are deferred.

To repeat integrated browser checks on this machine, build the demo with `VITE_DEMO_MODE=true npm run build --prefix apps/web -- --outDir ../../artifacts/BNDD-0017/ui15-integrated-demo-dist`, then run `node docs/design_docs/BNDD-0017/benchmark/ui15-integrated-browser.mjs`. The driver uses the existing local SekiLabs Playwright installation, routes only built files, blocks external requests and starts no server. Review screenshots/video in artifacts/BNDD-0017/ui15-integrated-*.png and ui15-integrated-1440.webm.
