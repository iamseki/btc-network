# BNDD-0017 execution plan

This plan accompanies the [accepted design doc](./BNDD-0017.md). On 2026-12-05 the owner authorized phase 1: “ok so lets start phase 01 and let me know when I have to give feedback”. UI-01 through UI-04 have since received explicit approval. The owner authorized UI-05, which is now ready for feedback. The gold-shine interaction review (UI-16) remains deferred to the end. Authorization to implement does not approve the resulting visual design or later interfaces.

**Human feedback is required for every interface change.** Work on one review unit at a time, incorporate the owner's feedback, and wait for explicit approval of that unit before implementing the next page or shared interface. Acceptance of the overall plan is not blanket approval of subsequent designs.

## Contents

- [Progress](#progress)
- [Human feedback cycle](#human-feedback-cycle)
- [Page and interface review queue](#page-and-interface-review-queue)
- [Feedback record](#feedback-record)
- [Phase 0: design and execution review](#phase-0-design-and-execution-review)
- [Phase 1: design system and representative page](#phase-1-design-system-and-representative-page)
- [Phase 2: remaining pages and shell](#phase-2-remaining-pages-and-shell)
- [Phase 3: R3F evaluation and conditional migration](#phase-3-r3f-evaluation-and-conditional-migration)
- [Phase 4: educational architecture conventions](#phase-4-educational-architecture-conventions)
- [Phase 5: final interaction polish](#phase-5-final-interaction-polish)
- [Execution rules and rollback](#execution-rules-and-rollback)
- [Current verification and withdrawn work](#current-verification-and-withdrawn-work)

## Progress

| Phase | Status | Updated | Branch / PR | Notes |
| --- | --- | --- | --- | --- |
| 0. Design and execution review | accepted | 2026-12-05 | feat/BNDD-0017-design-system | Owner gave phase 1 go-ahead after documentation and feedback workflow |
| 1. Design system and representative page | complete | 2026-12-05 | [PR #42](https://github.com/iamseki/btc-network/pull/42) | UI-01 approved and merged into main |
| 2. Remaining pages and shell | in_progress | 2026-12-05 | local main, based on `b48154f` ([PR #46](https://github.com/iamseki/btc-network/pull/46)) | UI-05 round 7 minimal active marker ready for feedback; local commits only, UI-06 pending |
| 3. R3F comparison and conditional migration | pending | 2026-12-05 | — | Replacement requires feature-parity and GPU evidence |
| 4. Educational architecture conventions | pending | 2026-12-05 | — | Boundaries and conventions only; no lesson implementation |
| 5. Final interaction polish | pending | 2026-12-05 | — | UI-16: one-shot gold shine after activation; implement last and request feedback |

## Human feedback cycle

A review unit is one page or a bounded, meaningful change to a shared interface. A large page can have several units; do not bundle independent interface changes to bypass feedback.

1. Before editing, state the next unit, its visible scope, and the accepted feedback from previous units that applies to it. The queue below proposes the order; the owner may reorder or split entries.
2. Implement only that unit. Keep candidate shared styles scoped or opt-in until their broader adoption is reviewed. No next-page implementation in parallel or while waiting for feedback.
3. Complete relevant checks and present a concrete review result: desktop and narrow-screen views, relevant loading/empty/error/populated states, interaction changes, and known verification limits. Provide a local inspection command when useful; start no dev/preview server unless requested.
4. Mark the unit `ready_for_feedback` and wait. Test success, screenshots, silence, or approval of an earlier page do not approve this unit.
5. Record requested changes, revise the same unit, run checks appropriate to those changes, and present it again. Mark `changes_requested` while revisions remain.
6. Only the owner's explicit approval marks the interface `approved`. Record the feedback and approval evidence before advancing.
7. Update accepted shared conventions and the remaining queue with what was learned. Apply those decisions to the next page. If an accepted change affects an earlier approved interface, identify the impact and review the necessary follow-up separately.

Technical fixes within the current unit can proceed without asking about each code edit. The checkpoint is the human review of each meaningful interface result. Do not treat a review status as a PR/merge status; record those separately in the existing phase tracker.

## Page and interface review queue

This is the sequence after plan acceptance. UI-01 round 2, UI-02 round 4, UI-03 round 2 and UI-04 round 1 are approved; remaining interfaces do not inherit visual approval. Each row is a separate feedback checkpoint, not a batch to implement together. Interface approval does not authorize merging PRs or starting all remaining interfaces together.

| Order / ID | Review unit | Main feedback focus | Review status |
| --- | --- | --- | --- |
| 01 / UI-01 | Network Analytics pilot | Approved reference: open sections, restrained retro typography and rounded game-style buttons | approved |
| 02 / UI-02 | Shared sidebar | Approved 16-bit platinum icons, pixel typography, minimal rows and gold selection | approved |
| 03 / UI-03 | Shared header and page navigation | Approved selected gold icon and rounded game-key selection | approved |
| 04 / UI-04 | Status page | Approved open totals/endpoint sections, status colors and accessible history controls | approved |
| 05 / UI-05 | Crawler Runs page | Run selection, detail hierarchy, progress and failures | ready_for_feedback |
| 06 / UI-06 | Risk library page | Topic discovery, card hierarchy and navigation | pending |
| 07 / UI-07 | Risk article/detail interface | Long-form reading, evidence widgets and in-page navigation | pending |
| 08 / UI-08 | API page | API positioning, documentation layout and existing action clarity | pending |
| 09 / UI-09 | Agent Guide page | Technical reading, code blocks, links and copy actions | pending |
| 10 / UI-10 | Connection page | Node input, handshake action, response and session log | pending |
| 11 / UI-11 | Peer Tools page | Ping/address workflows, tables and result readability | pending |
| 12 / UI-12 | Chain Height page | Action, loading/progress and result hierarchy | pending |
| 13 / UI-13 | Block Explorer page | Lookup/download actions, validation and block details | pending |
| 14 / UI-14 | Latest Snapshot overlay | Overlay framing, dismissal, replay labeling and navigation | pending |
| 15 / UI-15 | R3F globe candidate, if justified | Feature parity, visual layers, interaction, accessibility and measured performance | pending |
| 16 / UI-16 | Final button and icon activation shine | Smooth, visible, one-shot gold-coin glint after activation; timing, restraint and reduced motion | pending |

Use `in_progress` during implementation, `ready_for_feedback` when presented, `changes_requested` while revising, and `approved` only after explicit human approval. If the R3F candidate is rejected on evidence or feedback, record that outcome instead of forcing adoption. Any other new shared component treatment, visualization effect or future lesson interface must receive its own queue entry and feedback cycle.

The first page establishes a candidate design language. Later feedback can refine it; do not copy an early design across the remaining website before those pages are reviewed. An earlier approved page may need a separately reviewed follow-up when a later decision improves a shared convention.

## Feedback record

Record one short entry per feedback round beneath this section when actual feedback arrives. Link to the relevant message/review when available; otherwise record the date and a faithful summary of the owner's words. Do not invent approvals or interpret a question as acceptance.

Each entry must contain: review ID and round, date, presented scope/evidence, owner feedback, requested adjustments, how they were addressed, verification/remaining limits, explicit decision, and implications for the next pages. Scope preference changes to the current page or shared convention explicitly so that a page-specific exception does not become a global rule.

The owner requested human feedback for each interface change and a page-by-page rollout so lessons from one page adjust the following pages. This defines the workflow; it does not approve any page design.

On 2026-12-05 the owner authorized starting phase 1 and asked to be told when feedback is needed. The current handoff will request feedback on UI-01's typography, palette, density, chart readability and mobile layout after technical checks. Do not start UI-02 while waiting.

UI-01, round 1, 2026-12-05: the owner found too many highlighted squares and nested frames, and requested a more minimalist retro treatment with softer, slightly rounded game-style buttons. Requested changes: remove repeated card/metadata/statistic outlines, separate major sections with space and quiet rules, and replace stepped button borders with a short raised/pressed key treatment. Decision: changes requested; no later interface may start. Apply this feedback to the candidate before reconsidering shared conventions for later pages.

UI-01, round 2, 2026-12-05: removed the outer page frame and nested chart/statistic/metadata frames; retained spacing and quiet separators between major sections. Buttons now have 8px corners, one thin edge, a short lower shadow and a 2px pressed state. API actions use compact widths, and mobile status totals use two columns. Pixel heading, palette, data integrations and keyboard focus remain. Verification: 37 targeted page/shell/table tests and demo production build passed; Chromium at 320/390/1440px confirmed no overflow or page exceptions, borderless content panels, rounded/pressed buttons, 44px controls, chart-table keyboard access and unchanged Status styling. Screenshots: ignored `artifacts/BNDD-0017/review2-analytics-{1440,390,320}.png`. Decision: ready for another human review; no approval or progression to UI-02 implied. Normal-mode unit coverage ran; another normal production build and GPU/WebView benchmarks were not needed for this styling-only iteration.

UI-01 approval, 2026-12-05: owner explicitly replied “approved it!” to the round 2 handoff (implementation commit `53a3caf`). Decision: approved. Carry forward open sections, quiet separators, understated metadata, sparse pixel typography, and 8px game-style buttons with subtle raised/pressed feedback. UI-02 (shared sidebar) is next in the queue and still needs its own implementation and human review. No PR merge or later interface approval was requested.

UI-02 authorization, 2026-12-05: owner replied “cool go ahead” after UI-02 was identified as next. Scope: shared sidebar and its navigation triggers/footer, preserving routes, runtime capability gates, collapse/expand and mobile selection behavior. Apply UI-01's approved restraint: unboxed icons and rows, a single active accent, rounded hover controls, and visible focus. Branch `feat/BNDD-0017-sidebar` starts from UI-01's approved branch; PR #42 remains open and will not be merged without instruction. UI-03 and later interfaces remain pending.

UI-02, round 1, 2026-12-05: removed nested icon/row/footer frames; added quiet rounded hover states, one active gold marker, 44px targets, active-page/expanded semantics, body-portaled collapsed tooltips and hidden closed-mobile navigation. Verification: 32 targeted shell/tooltip/scrollbar tests and demo production build passed. Chromium checked desktop collapse/expand widths, tooltip visibility beyond the rail, focus/Escape dismissal, active destination updates, mobile drawer opening/page-selection closing/overlay dismissal at 320/390px, and absence of horizontal overflow/page exceptions. Screenshots are in ignored `artifacts/BNDD-0017/ui02-{collapsed-1440,expanded-1440,mobile-390,mobile-320}.png`. Browser processes/contexts closed in `finally`; no preview server or dependency install was used. `graphify update .` completed with the existing parser/indexing limitations. Decision: ready for human feedback; do not start UI-03. New review branch/PR is based on the still-open UI-01 branch so its diff stays scoped to the sidebar. Full-suite, Firefox/Safari and Tauri WebView checks were not repeated for this slice.

UI-02 feedback, 2026-12-05: the owner found the layout much improved but requested more retro/8-bit/game-like fonts and icons instead of the retained mono labels and thin icons. Preserve the minimal layout, use the existing pixel display font for short navigation labels, and introduce a coherent local SVG pixel icon family. Decision: changes requested; return the revised sidebar for another review before UI-03.

UI-02, round 2, 2026-12-05: navigation now uses the existing self-hosted Press Start 2P font (10px labels, 9px short captions/tooltips/footer action) and a coherent local 20px SVG pixel icon family, including collapse arrows and coffee action. Descriptive text keeps its functional font. No icon/font package was installed. Verification: 32 targeted shell/tooltip/scrollbar tests, demo production build and Chromium checks at 1440/390/320px passed. Expanded labels fit without wrapping/clipping; icons are decorative and use crisp integer-grid rendering; previous tooltip, active-state and mobile navigation checks still pass. Screenshots inspected at `artifacts/BNDD-0017/ui02-r2-{collapsed-1440,expanded-1440,mobile-390,mobile-320}.png`. `graphify update .` refreshed code relationships. Decision: ready for another human review; UI-03 remains pending. Full-suite and real-device/WebView checks were not repeated.

UI-02 feedback, round 3, 2026-12-05: owner requested a 16-bit-like icon version to compare a more polished retro/modern mix. Scope this revision to icons: finer 24px geometry, stepped contours and restrained highlight/shadow facets. Keep the pixel typography and minimal layout unchanged. Provide actual-size and enlarged comparison artifacts with the previous flat icons. Decision: exploring a candidate; no UI-02 approval or progression to UI-03.

UI-02, round 3 result, 2026-12-05: implemented the 24px faceted icon family, inheriting muted/gold state colors and adding restrained light/shadow layers. No new dependencies, application settings, fonts or animation were added. Verification: 32 targeted tests, demo production build and Chromium checks at 1440/390/320px passed; labels still fit and existing navigation/tooltip behavior remains intact. Screenshots inspected: `artifacts/BNDD-0017/ui02-r3-{expanded-1440,collapsed-1440,mobile-390,mobile-320}.png`. Comparison sheet `ui02-r3-icon-comparison.png` shows actual-size and 4× views of old/new icons, generated from actual rendered SVGs and archived previous paths. `graphify update .` refreshed code relationships. Decision: ready for owner review; UI-03 remains pending. Full-suite and WebView checks were not repeated for this icon-only iteration.

UI-02 feedback, round 4, 2026-12-05: owner prefers the 16-bit direction but finds the gray finish lifeless. Request: a brighter silver/platinum appearance while preserving the distinct clicked/selected state. Scope: cooler platinum idle/hover colors and brighter facet highlights; retain gold selection, icon geometry, typography, layout and navigation behavior. Decision: small visual revision requested; UI-03 remains pending.

UI-02, round 4 result, 2026-12-05: added semantic platinum idle/hover tokens, brightened facet highlights and softened shadows. Selected navigation still uses Bitcoin gold and its existing active marker/background. Verification: two focused tooltip/interaction tests and demo production build passed; Chromium at 1440/390/320px verified label fit, navigation behavior and no overflow/exceptions. Explicit color assertions confirmed platinum idle (`#cbd5e1`), near-white hover (`#f1f5f9`) and gold after selection (`#f5b301`). Screenshots inspected at `artifacts/BNDD-0017/ui02-r4-{expanded-1440,collapsed-1440,mobile-390,mobile-320}.png`. `graphify update .` refreshed code relationships. Decision: ready for human review; UI-03 remains pending. The full shell suite and WebView checks were not repeated for this color-only tweak.

UI-02 approval and UI-03 authorization, 2026-12-05: owner said “thats nice, way better the last version, lets go ahead to the next phase”. Treat the platinum 16-bit sidebar (commit `39a19e5`) as approved, and proceed to the next queued interface, UI-03. Carry forward pixel typography/icons, platinum idle and gold selected states, unboxed groups and quiet rounded controls. UI-03 scope: header title, page-view navigation, risk filter/node context, and snapshot entry control; snapshot overlay and remaining pages stay pending. Branch `feat/BNDD-0017-header` starts from the approved sidebar branch, with no PR merge implied.

UI-03, round 1 result, 2026-12-05: reused the approved pixel destination icons and typography in the header; removed the framed icon, boxed tab tray and nested snapshot badge. View buttons use a gold underline and `aria-current="page"`. Navigation takes its own row below desktop widths, with horizontal scrolling when needed. The Risk filter uses the same pixel icon family and a 44px field; peer addresses wrap without a frame. The snapshot entry has a named 44px mobile target, compact verified counts and explicit demo provenance; its state reads Updating/Ready. Routes, callbacks, polling and the UI-14 overlay remain intact. Verification: 38 targeted tests, the full frontend suite (120 tests / 25 files) and demo production build passed. Existing Recharts jsdom-size and bundle-size warnings remain. Chromium at 1440/900/390/320px passed active-view changes, keyboard snapshot opening/focus, overlay dismissal, Risk filtering, peer context, API-view selection, target sizing and overflow/exception checks. Screenshots inspected: ignored `artifacts/BNDD-0017/ui03-{overview,risk,peer}-{1440,900,390,320}.png`. `graphify update .` completed with existing parser/indexing limitations; generated graph files remain outside this slice. WebView and other browser engines were not checked. Decision: ready for human feedback; UI-04 must wait for explicit approval.

UI-03 feedback and round 2 result, 2026-12-05: the owner likes the typography but requests selected gold for the current page icon and a more retro/game-like view selection instead of the underline. Applied the selected icon color and replaced the underline with a rounded gold key, dark text, a short lower shadow and a 2px pressed state. Inactive views remain unboxed and platinum; added vertical space to avoid clipping the key shadow. Verification: 29 App tests and demo production build passed. Chromium at 1440/390/320px verified gold selection, no underline, 8px corners, pressed movement, keyboard focus, selection changes, 44px targets and no document overflow/page exceptions. Inspected `artifacts/BNDD-0017/ui03-r2-{header,overview}-{1440,390,320}.png`. Graphify updated AST relationships; generated files remain outside the UI commit. The earlier full 120-test gate remains the broader baseline; it and WebView checks were not repeated for this styling-only revision. Decision: ready for another human review in PR #44; no UI-03 approval or progression to UI-04.

UI-03 approval and UI-04 authorization, 2026-12-05: owner said “Cool ! Approved, lets go to the next phase”. UI-03 round 2 (`5193cef`) is approved. Start the next queued unit, Status (UI-04), on `feat/BNDD-0017-status`, based on the header branch. Carry forward open sections, pixel headings/icons, platinum inactive and gold selected states, rounded game-style controls and no nested frames. Scope: totals, freshness, history controls/table/mobile rows, loading/empty/error presentation and data provenance. Preserve API/adapter boundaries, polling, stale classification and bounded history. No merge of PR #44 or advance to UI-05 is authorized.

UI-04, round 1 result, 2026-12-05: Status now uses open totals and endpoint sections, pixel headings/refresh icon, quiet separators and square mint/coral/gold/blue status indicators. Preserved functional endpoint/message/date fonts, native desktop table and stacked phone layout. History windows use approved game-style controls. Kept the 96-bucket bound and aggregation; added roving keyboard selection (ArrowLeft/ArrowRight/Home/End), selected semantics/details and named 44px newer/older actions so tiny history buckets are not the only touch controls. Demo data is labeled, pending/failed totals use dashes, and notices expose loading/empty/error states. No global Status primitive, API contract, freshness threshold, polling or adapter was changed. Verification: 36 targeted tests and the full 122-test frontend suite passed; demo production build passed. Browser review caught and corrected tablet intrinsic-width overflow and missing history color utilities. Final Chromium checks at 1440/900/390/320px passed table/mobile rendering, totals/provenance, history colors and window selection, keyboard focus/arrows, touch controls, refresh, direct `/status` and analytics-subview entry paths, and no document overflow/page exceptions. Screenshots inspected: `artifacts/BNDD-0017/ui04-status-{1440,900,390,320}.png`. Graphify updated AST relationships; generated files remain outside this UI slice. Existing Recharts/jsdom and bundle-size warnings remain; WebView/other browser engines were not checked. Decision: ready for human feedback; UI-05 must wait for explicit approval. Branch is stacked on approved UI-03, with no merge implied.

UI-04 approval and UI-16 scheduling, 2026-12-05: owner approved Status (`fafdc7e`, PR #45) and requested a smooth, noticeable shine like a retro gold coin, playing once after clicking buttons or icons. Add this to the end of the review queue and execution plan. This authorizes planning the effect, not applying it now. UI-16 is a separate shared-interface feedback checkpoint after the remaining pages, the UI-15 decision (including a decision to retain the existing globe), and educational conventions. Current approved interfaces keep their existing effects until that review. UI-05 remains the next page; no PR merge is implied.

Workflow update, 2026-12-05: owner requested a PR with the docs now, then no further automatic PRs: use the most up-to-date main, commit locally, and leave direct pushes to the owner. GitHub confirms PR #42 merged into main, while #43–45 merged into their feature-branch parents; latest main (`38fe2b7`) still lacks the approved sidebar, header and Status. The final consolidation PR therefore carries those already-approved changes plus current docs from a fresh branch based on latest main. It adds no new interface implementation. Subsequent work uses local main commits under the temporary owner exception in `AGENTS.md`; human feedback gates and UI-16's deferred status remain unchanged. Preserve existing graph edits and unrelated files. This request does not authorize an agent push to main or another interface migration.

UI-05 authorization, 2026-12-05: owner said “cool go ahead to the next step”. PR #46 is merged; fetched origin and fast-forwarded local main to `b48154f`, preserving unrelated graph/cache edits. Start Crawler Runs only under the local-commit workflow; no new PR or push. Scope: open run list/summary/detail sections, pixel headings and icons, selected-state semantics, readable tables, responsive layout and loading/empty/error feedback. Preserve the 10-run read bound, selection/refresh behavior, controlled sub-navigation and adapter contracts. UI-06 and the deferred UI-16 shine remain pending.

UI-05, round 1 result, 2026-12-05: opened the outer page, run rows, summary metrics and selected-run metadata instead of nested frames. Pixel headings, chevrons and the existing refresh glyph carry the retro treatment; IDs, counts, timestamps and table data retain functional fonts. Selected rows have a quiet gold fill/chevron and `aria-pressed`; standalone panel controls reuse approved game-style buttons. Kept the ten-run read bound, selected run/panel on refresh, callbacks, adapters and four detail slices. Summary values now follow the selected run while its detail loads. Tables have native captions and focusable local scroll regions; loading/empty/error notices expose status/alert semantics, and provenance is visible. Added only inert style/selected-state hooks to shared analytics primitives; API-page styling remains outside the scoped overrides. Verification: all 122 frontend tests / 25 files and demo production build passed, covering selection, bounded reads, panel/refresh preservation, demo labeling and empty/error feedback. Chromium at 1440/900/390/320px passed all detail panels, run keyboard selection, refresh retaining selection, 44px actions, scoped typography/open summaries and no document overflow/page exceptions. Inspected `artifacts/BNDD-0017/ui05-{overview,checkpoints}-{1440,900,390,320}.png`. Graphify refreshed AST relationships; generated files remain outside the UI commit. Existing Recharts/jsdom and bundle-size warnings remain; WebView and other browser engines were not checked. Decision: ready for human feedback. Commit locally on main, with no push/PR; UI-06 waits for explicit approval and UI-16 remains deferred.

UI-05 feedback and round 2 result, 2026-12-05: owner finds the four view buttons inside Selected Run awkward and requests an 8-bit combobox, Overview first/default, with an obvious selectable affordance and better use of space. Replaced those buttons with one compact, labeled View control; run selection and shell header navigation remain separate. Inspected the 8bitcn Select registry source and adapted its retro typography/dropdown treatment to a native HTML select, using the local font, 8px corners, visible edge, gold pixel arrow and 44px target. No Radix/search/popover dependency or upstream font request was added. Kept Overview first/default and preserved all four views, controlled callbacks and selected view/run on refresh. Verification: 35 page/shell tests and demo production build passed. Chromium at 1440/900/390/320px passed default/option ordering, native keyboard selection, all detail views, run selection, refresh retaining view/run, target sizing and no document overflow/page exceptions. Inspected `artifacts/BNDD-0017/ui05-r2-{overview,checkpoints}-{1440,900,390,320}.png`. Graphify refreshed AST relationships. The earlier 122-test suite remains the broader baseline; it and WebView checks were not repeated for this bounded revision. Decision: ready for another human review; commit locally without push/PR, and do not start UI-06.

UI-05 feedback and round 3 result, 2026-12-05: owner rejected the native dropdown as visually disconnected, supplied `https://www.8bitcn.com/docs/components/combo-box`, and requested the control beside Selected Run / Completed. Inspected the actual Combo Box example and registry at upstream revision `9642217f41d66d5410cc3fb54a4d582c14bd8d18`, correcting round 2's use of the separate Select reference. Removed the unused native Select and added a custom searchable Combobox using existing React/portal primitives. Adapted the reference's custom popup, search row, pixel checkmark and option styling to platinum/gold with restrained framing. Its compact trigger is now adjacent to the heading/status; mobile keeps the trigger alongside the heading while the phase may wrap beneath the title. Overview remains first/default; selecting the current view does not clear it. Added keyboard/filter/empty/outside-dismissal/disabled-state tests, focus return and viewport positioning with listener cleanup. No dependency install, remote font, API or deferred shine changes. Verification: all 125 tests / 26 files and demo production build passed. Chromium at 1440/900/390/320px checked heading placement, open custom popup bounds, search/no-results, arrow/Enter selection, Escape/outside dismissal, 44px controls/options, all views, selected run/view on refresh and no document overflow/page exceptions. Open-menu screenshots are included at `artifacts/BNDD-0017/ui05-r3-{overview,popup}-{1440,900,390,320}.png`. Graphify refreshed AST relationships. Existing chart-size/bundle warnings remain; WebView and physical-device keyboard behavior remain unverified. Decision: ready for another human review; commit locally without push/PR and keep UI-06 pending.

UI-05 feedback and round 4 result, 2026-12-05: owner requested removal of the unnecessary Find a view search field, direct exposure of the four choices, and a gold button-like Overview trigger with smooth, minimal 3D bounce on click. Removed the input, filter state and no-results UI; opening the compact 188px popup now exposes all options. Kept Overview first/default and the heading-adjacent placement. The trigger uses approved gold/dark colors and lower shadow, presses down 2px, and eases back with a restrained rebound; reduced motion removes the transition while keeping static pressed feedback. This is scoped to the current trigger, not the deferred UI-16 shine. Focus now stays on the select-only combobox with active-descendant semantics; arrows/Home/End/Enter/Space, Escape, Tab, outside dismissal and disabled behavior remain supported. Verification: 38 combobox/page/shell tests and demo production build passed. Chromium at 1440/900/390/320px passed direct options/no search, heading placement, keyboard/touch selection, refresh preservation, popup bounds and no document overflow/page exceptions. Normal-motion sampling confirmed the 2px press, roughly 0.2px upward rebound and return to zero; reduced-motion contexts confirmed zero transition duration. Inspected `artifacts/BNDD-0017/ui05-r4-{overview,popup}-{1440,900,390,320}.png`. Graphify refreshed AST relationships. The earlier 125-test suite remains the broader baseline; it and WebView checks were not repeated for this revision. Decision: ready for another human review; local commit only, no push/PR, UI-06 pending.

UI-05 feedback and round 5 result, 2026-12-05: owner finds the gold trigger too large for the Selected Run heading row and requests a smaller local treatment. Reduced the desktop trigger from 44px to 30px high, changed fixed 148px width to content-sized with a 112px minimum, reduced type/arrow/padding, and softened the depth to a 2px base with a 1px press/rebound. Coarse-pointer targets remain 44px high; popup options retain 44px targets. Placement, all four views, selection and reduced-motion behavior remain intact. Verification: three focused combobox tests and demo production build passed. Chromium at 1440/900/390/320px confirmed compact desktop sizing, touch sizing, unclipped labels across views, heading alignment, selection/refresh and no overflow/page exceptions; normal-motion sampling confirmed a 1px press, slight rebound and return to rest. Inspected `artifacts/BNDD-0017/ui05-r5-header-{1440,320}.png`, with full overview/popup previews at the same revision prefix. Graphify refreshed relationships. Full-suite and WebView checks were not repeated for this CSS-only adjustment. Decision: ready for another review; commit locally without push/PR and keep UI-06 pending.

UI-05 feedback and round 6 result, 2026-12-05: owner requests option text matching the compact button's size and centered with it. Matched option labels to 8px/16px typography, centered their text independently of the absolutely positioned checkmark, and centered the popup beneath the trigger while retaining viewport-edge clamping. Selection, target heights and press/rebound behavior remain unchanged. Verification: three focused combobox tests and demo production build passed. Chromium at 1440/900/390/320px asserted matching computed font sizes, centered label geometry, centered/clamped popup placement, keyboard/touch selection, refresh preservation, press/rebound and no overflow/page exceptions. Inspected `artifacts/BNDD-0017/ui05-r6-popup-{1440,320}.png`; other review views use the same revision prefix. Graphify refreshed AST relationships. Full-suite and WebView checks were not repeated for this alignment adjustment. Decision: ready for another review; local commit only, no push/PR, UI-06 pending.

UI-05 feedback and round 7 result, 2026-12-05: owner requests the orange left marker in the open selector cover 50% or less of the active row. Replaced the full-height inset line with a 2px-wide, vertically centered marker spanning 40% of the row height. Typography, centering, options and interaction stay intact. Verification: three focused combobox tests and demo production build passed; Chromium at 1440/320px verified the marker's height/centering, existing option/popup alignment, selection, refresh and press/rebound behavior with no overflow/page exceptions. Inspected `artifacts/BNDD-0017/ui05-r7-popup-1440.png`; mobile and other views use the same revision prefix. Graphify refreshed relationships. Full-suite and WebView checks were not repeated for this CSS-only refinement. Decision: ready for review; local commit only, no push/PR, UI-06 pending.

## Phase 0: design and execution review

Deliverables: `BNDD-0017.md`, this execution plan, and the design-doc index entry. Keep the BNDD status `proposed` and implementation phases `pending` until reviewed. Do not change product code, dependencies, the live component registry, or settled agent guidance during this step.

Review points:

- Which SekiLabs foundations transfer, and which brand elements remain specific to SekiLabs.
- 8bitcn source adaptation, token ownership, typography, accessibility, and the representative Network Analytics page.
- Retaining existing Recharts/SVG views and the current globe initially.
- The R3F comparison matrix, compatibility assumptions, performance targets, and conditional replacement criteria.
- Boundaries between generic UI, visualization, rendering, Bitcoin domain logic, API adapters, state, and simulated education.

Done: the owner has reviewed both documents, requested changes have been reconciled, and the BNDD is accepted before implementation starts. This includes the proposed queue and per-interface feedback cycle. Record that review fact; do not infer acceptance from a successful prototype or test run.

## Phase 1: design system and representative page

Prerequisite: accepted BNDD and execution plan. Create a dedicated `feat/BNDD-0017-design-system` branch, using a new suffix if that branch exists. Keep this slice reviewable before migrating the website.

Targets:

- `apps/web/src/styles.css`: semantic tokens, typography, geometry, focus, motion, and shared panel styles.
- Existing `components/ui/{button,card,badge,text-input,chart}.tsx`: inspected 8bitcn adaptations with preserved exports, variants, refs, events, and native semantics; stage visual adoption so the pilot does not restyle unreviewed pages.
- `apps/web/components.json`: register the verified 8bitcn source after review.
- New `components/visualization/` modules only for implemented theme, accessible chart-table, and data-source labeling needs.
- `components/analytics/last-run-dashboard.tsx`, `components/analytics/country-globe.tsx`, and `pages/network-analytics-page.tsx`: representative composition and theme integration, preserving data/renderer behavior.
- Local font/license assets if the typography choice is accepted, plus concise agent usage guidance published with the implementation.

Work:

1. Capture the baseline build payload and existing page behavior before edits. Recheck the current source rather than assuming the withdrawn patch is still applicable.
2. Inspect selected component source, registry metadata, dependencies and licenses. Adapt into existing exports; avoid a second primitive tree or unused upstream wrappers.
3. Centralize candidate colors, typography, borders, shadows, focus and spacing conventions. Keep their new visual treatment scoped to the pilot pending feedback; retain functional fonts for long text and technical data.
4. Apply the design to Network Analytics first. Preserve queries, polling, callbacks, globe interactions, preview mode, responsive ordering and web/desktop adapter boundaries.
5. Add consistent chart styling, accessible exact values, and explicit observed/demo labels. Keep country markers labeled as representative aggregates.
6. Present UI-01, incorporate feedback, and obtain explicit approval. Only then document accepted usage conventions, update agent routing, and carry those decisions into UI-02.

Done: loading, empty, error, populated, and demo states work; page routes/actions remain intact; labels, focus, keyboard interaction, touch controls, contrast, reduced motion and narrow-screen layouts are checked. The owner has explicitly approved UI-01 after requested changes, with feedback recorded, before phase 2 starts.

Verification: targeted behavior tests, then `npm run test --prefix apps/web` and `npm run build --prefix apps/web`; verify the demo build as relevant. Check 320/390/1440px layouts and inherited primitive behavior on other pages. Record browser and runtime limits explicitly. Run `graphify update .` after code changes. Do not launch a dev or preview server unless requested.

## Phase 2: remaining pages and shell

Prerequisite: explicit approval of UI-01, feedback recorded, and design corrections incorporated.

Follow UI-02 through UI-14 in the current owner-reviewed queue, one entry at a time. Reuse accepted primitives and tokens; remove page-local rounded/gradient/color treatments as each surface migrates. Keep runtime-capability gates, navigation URLs, collapsed-sidebar overflow tooltips, API docs behavior, and page actions unchanged. Incorporate each page's feedback into shared conventions and the next entry before starting it; do not migrate page groups ahead of review.

Done: each page and shared-interface entry has its own recorded human approval and relevant checks; page-local styling exceptions are justified; responsive layout and keyboard behavior remain usable; no stale guidance claims an incomplete migration is finished.

Verification: relevant page tests for the current unit, broader frontend checks when shared changes justify them, and actual mobile/desktop browser checks. Complete the full frontend gate before the phase's final PR review. Exercise desktop-backed workflows in a Tauri WebView when available; run desktop Rust tests only if its bridge changes. Backend changes require a separate justified scope.

## Phase 3: R3F evaluation and conditional migration

Prerequisite: accepted visual foundation. Review dependency manifests, metadata and scripts; obtain permission before dependency installs as required by repository safety guidance. Recheck current React/Fiber/Three.js/Drei compatibility at that time.

First build a bounded comparison that isolates generic rendering from analytics. Preserve all current globe features: rotation, zoom, reset, hover, pinning, shortcuts, replay, preview mode, resizing, local assets and non-WebGL fallback. The scene must consume renderer-neutral IDs, positions, values and callbacks rather than crawler clients or API DTOs.

Use instancing/buffers instead of per-node React/HTML elements. Start with bounded DPR and demand rendering. Handle reduced motion, hidden/offscreen pauses, cleanup, resource disposal and context loss. Add pixel effects only after measuring their render-target/fill-rate cost.

Verification matrix: 32 country aggregates and synthetic 1k/10k/50k points, with explicit synthetic-data labels. Compare current and candidate renderers on the same hardware/browser. Record median/p95 frame time during rotation/picking, idle rendering, draw calls, mount/unmount memory, payload, browser/GPU/DPR and mobile input. Cover intended browsers and Tauri WebViews. The BNDD's targets are proposed acceptance budgets, not achieved measurements.

Done: evidence supports the replacement, feature parity/accessibility/fallback behavior pass, and the owner has reviewed and explicitly approved UI-15 after feedback. Technical measurements alone do not approve a new globe interface. If evidence or feedback does not support replacement, keep the existing globe and document the result. If replacement proceeds, remove obsolete dependencies and avoid maintaining two renderers indefinitely. Real node positions, geographic clustering layers and animated observed edges require corresponding data contracts; never fabricate them.

## Phase 4: educational architecture conventions

Document the boundary for future `features/education/`: deterministic state transitions, explicit user actions, rendering driven by state, local state/reducers first, and simulated-data labels visible in the experience. Keep live analytics clients and protocol parsing outside the simulation state model.

Record when Motion or React Flow would earn their dependency cost. Fixed diagrams can use SVG/HTML; coordinated animation or interactive diagram editing requires a concrete experience first. Do not install either library or create empty framework directories now.

Done: future agents can place a lesson without mixing simulations with observations, inventing network topology or introducing a global state framework. Implementing a handshake lesson, propagation simulator, challenges or achievements is a separate follow-up, not authorization granted by this plan.

## Phase 5: final interaction polish

Prerequisite: complete the preceding page/interface reviews, record the UI-15 renderer decision even if no replacement proceeds, and finish phase 4 conventions. UI-16 is the final visual review item, not an effect to add during earlier page migrations.

Implement a restrained retro gold-coin shine on activated buttons and interactive icon controls. Use a smooth gold-to-pale glint that is noticeable at normal size and plays once per activation; start with roughly 600ms as a review candidate, then tune with human feedback. Keep the minimal layout and the existing rounded, raised/pressed control treatment.

- Trigger from the control's native activation so mouse, touch and keyboard receive the same feedback. Decorative icons do not become controls; an icon inside a button shares one effect with its button. Disabled controls do not trigger it.
- Do not loop or trigger the shine on idle, hover, focus, mount or polling. Rapid activations restart a single effect rather than queueing or stacking effects. It signals activation, not successful completion of an asynchronous action.
- Preserve selected gold/platinum states, labels, keyboard focus, click handlers and layout. The decorative layer must not intercept input or obscure text. Respect `prefers-reduced-motion` by omitting the moving shine and retaining existing static/pressed feedback.
- Prefer a small shared CSS treatment using transform/opacity and existing tokens, without an animation dependency. Inspect actual controls at implementation time rather than adding unused infrastructure now.

Verification: check one visible pass per mouse/touch/keyboard activation, repeat clicks, disabled controls, no doubled button/icon effect, reduced motion, cleanup after navigation and no clipping or layout shifts. Review desktop and narrow-screen samples across previously approved interfaces, including selected and inactive icon controls. Run relevant behavior tests and the frontend build. Present the effect for its own human feedback; tune and obtain explicit UI-16 approval before treating this polish as complete.

## Execution rules and rollback

- Preserve Rust/API behavior, existing routes, runtime adapters, bounded reads, polling and responsive ordering.
- Keep SekiLabs reference-only. Do not install packages, publish, deploy or change remote state as part of this documentation step.
- Work on one page or bounded shared-interface unit at a time. Do not begin the next unit until the owner explicitly approves the current result and its feedback is recorded. Use semantic commits and keep this tracker aligned with the active local commit or final PR.
- Owner workflow update (2026-12-05): after the final approved-UI/docs consolidation PR, do not automatically create more PRs or push. Fetch current `origin/main`, update local `main` while preserving unpublished commits and unrelated edits, and commit subsequent BNDD-0017 work locally on `main`. The owner handles direct pushes. The temporary exception in `AGENTS.md` supersedes the default feature-branch/PR workflow; it does not bypass interface feedback.
- Revert a problematic visual slice through its own commit, preserving data contracts and backend state. Do not combine the initial UI migration with a renderer replacement; that keeps rollback and regression diagnosis focused.
- Reuse a withdrawn patch only after acceptance and fresh source review; do not automatically apply it when this document is opened.

## Current verification and withdrawn work

The earlier local implementation was started before the requested documentation-first review, then withdrawn and preserved in ignored `artifacts/BNDD-0017/deferred-implementation.patch`. After the owner's phase 1 go-ahead, selected parts were reviewed and reused. The current implementation scopes visual changes to Network Analytics instead of applying the earlier global restyle. The archived build is historical material, not the active candidate.

Earlier prototype test/build/browser results remain historical exploration evidence in ignored artifacts. They do not mark phase 1 complete, establish design approval, or verify a future implementation. The measured pre-change payload remains in the BNDD as a baseline; refresh it when implementation begins. GPU, cross-browser, real-device and WebView performance remain unmeasured.

Phase 1 verification:

- Frontend suite: 117 tests passed across 24 files, including demo provenance, errors, chart attributes/tooltips and exact-value tables. Existing Recharts jsdom-size warnings remain.
- Normal production build and demo production build passed. Existing large-chunk warnings remain; no dependencies were installed or added.
- Headless Chromium at 320/390/1440px: no horizontal overflow or page exceptions; 44px refresh/globe controls, visible keyboard focus, four labeled charts, Enter-to-open chart data, display font and pixel frame verified. Navigation to Status confirmed its shared buttons retain their existing 6px radius. Screenshots inspected. The runner reused already-installed Playwright and intercepted built files; no dev/preview server was started. Browser contexts/process were closed with `finally` cleanup.
- `git diff --check` and documentation link checks passed. `graphify update .` completed AST-only; SQL/HCL parser omissions and semantic-doc indexing limitations remain unchanged. Generated graph changes were not bundled into the UI review.
- Logs, screenshots and temporary browser harness remain in ignored `artifacts/BNDD-0017/`. To inspect locally, run `VITE_DEMO_MODE=true npm run dev --prefix apps/web` and open Network Analytics.
- Rust/API/desktop bridge code was not changed. GPU benchmarks and Firefox/Safari/real-device/Tauri WebView checks were not run; the existing globe renderer remains in place.

Tests and builds establish technical readiness only; the owner's visual feedback remains a separate gate. Preserve pre-existing graph cache edits.
