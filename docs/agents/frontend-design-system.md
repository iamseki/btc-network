# Frontend design system pilot

[BNDD-0017](../design_docs/BNDD-0017/BNDD-0017.md) governs the refactor. The owner approved UI-01 (Network Analytics), round 2, on 2026-12-05. It is the visual reference for subsequent individually reviewed interfaces; do not apply it across the website in one batch.

## Scope and usage

`apps/web/src/styles.css` imports `components/visualization/observatory.css`. Its `.observatory-theme` root scopes the palette, typography, chart colors, controls, tooltips and motion rules to Network Analytics, the header, Status, Crawler Runs, the approved Risk library/article, API/Agent Guide and the Connection candidate (UI-10). Existing shared primitives retain their appearance elsewhere. The global font-face/display token is inert until explicitly used.

- Keep existing `Card`, `Button` and `Badge` exports. Their `data-slot` attributes provide stable styling targets; button `data-variant` and `data-size` retain native behavior while allowing scoped adaptation.
- Use `Button size="icon"` with an accessible name for a 44px action. Use the existing normal variants for other actions.
- Use open `instrument-panel` sections and spacing instead of nested bordered cards. `observatory-section` adds a single quiet separator between major sections; `visualization-tooltip` retains a small floating surface. Metadata badges are understated text, not framed chips.
- Buttons have an 8px radius, one thin edge, a short lower shadow and a 2px pressed state. Keep ghost/icon controls quiet and preserve visible keyboard focus. Avoid decorative stepped frames or multiple outline layers. Approved reference tokens live in the scoped stylesheet; keep Tailwind's spacing scale.
- Use `font-display` for short headings and sidebar navigation labels. Keep prose, descriptive help, tables and protocol data in existing functional fonts.
- Use `chartTheme`, `ChartContainer` and `ChartTooltipContent` for the current aggregate charts. `ChartDataTable` supplies native disclosures with full labels and exact counts. Preserve responsive sizing, readable labels and disabled chart-data animations.
- Use `DataProvenance` to distinguish `observed`, `demo` and future `simulation` data. Country globe markers remain aggregates at representative locations; no observed peer edges or individual coordinates are implied.
- New visual units, including shared shell changes, must follow the [feedback queue](../design_docs/BNDD-0017/implementation-plan.md#page-and-interface-review-queue).

## Approved sidebar (UI-02)

The owner approved UI-02 round 4 on 2026-12-05. Keep navigation rows and icons unboxed, use quiet rounded hover states, and reserve one small gold marker plus `aria-current="page"` for the active destination. Triggers/rows/support actions have 44px targets. Collapsed tooltips render through a body portal so scroll containers do not clip them; they support pointer/focus, Escape, scroll/resize dismissal and listener cleanup. A closed mobile drawer uses CSS visibility to keep its offscreen controls out of keyboard navigation while the desktop rail remains visible. Preserve 72px/252px desktop widths, current routes, runtime capability gates, mobile selection closing, overlay dismissal and the support link.

Use the self-hosted pixel font for navigation labels, group captions, short tooltip labels and the footer action. The approved 16-bit-inspired `PixelIcon` glyphs use a finer 24px integer grid, stepped contours, small highlights and shaded facets, retaining `currentColor` for the main face and active state. Icons remain decorative and use `crispEdges`; no icon dependency is added. Preserve accessible labels, readable footer descriptions and the unboxed layout. The earlier flat 20px version is retained only in review artifacts for comparison, not as an application setting.

Idle navigation uses `text-platinum` (`#cbd5e1`), hover uses `text-platinum-strong` (`#f1f5f9`), and the selected destination retains Bitcoin gold. Facets use a lighter 28% shadow and brighter 65% highlight. Preserve the distinct selected marker/background and avoid idle animation or extra glow.

## Approved header (UI-03)

The owner approved UI-03 round 2 on 2026-12-05. Reuse the destination icon map for the sidebar and header; the current page's header icon uses selected gold. Keep the title in pixel type and subview/node data in functional mono. Page-view navigation has no outer tray. Following round 2 feedback, the selected view uses a rounded gold game key with dark text, a short lower shadow and a 2px pressed state instead of an underline. Inactive views remain unboxed/platinum. Preserve `aria-current="page"`, native button keyboard behavior, visible focus and 44px targets. At narrower widths, navigation occupies its own horizontally scrollable row. Peer node addresses wrap without a frame, and the Risk filter retains its controlled value and callback.

The snapshot entry is a quiet rounded control with an unboxed antenna glyph, compact verified counts and explicit demo provenance. Its updating state does not claim live observation. Mobile retains a named 44px icon control. This approval covers the entry only; the snapshot overlay remains UI-14. Preserve all existing page selection, snapshot opening/dismissal, runtime gates and data behavior.

## Approved Status (UI-04)

The owner approved UI-04 round 1 on 2026-12-05. Use open totals and endpoint sections with quiet separators; keep endpoint addresses, messages, timestamps and history details in functional fonts. Pixel headings, square status dots and mint/coral/gold/blue state colors carry the retro identity without nested frames or pulsing indicators. Label demo data explicitly and show unavailable totals while the initial read is pending or fails. Scope status label overrides to `status-page.css`; do not restyle `Status` globally.

Reuse approved game-style buttons for the selected history window and 44px refresh/newer/older actions. Dense history remains capped at 96 clickable buckets. Provide one keyboard stop per history strip with ArrowLeft/ArrowRight/Home/End selection, plus named 44px newer/older controls for touch. Keep selected details textual, labeled and announced. Desktop retains a native table in a focusable scroll region; phones use open stacked endpoint sections. Preserve 30s polling, five-minute freshness, existing history aggregation, both Status entry paths and API boundaries.

## Approved Crawler Runs (UI-05)

The owner approved UI-05 round 7 on 2026-12-05. Keep the run list and summary/detail sections open; selected runs use a quiet gold background and pixel chevron with `aria-pressed`. Use pixel section headings and the shared refresh glyph, retaining functional fonts for IDs, counts, timestamps and table data. Local overrides in `crawler-runs-page.css` remove summary/DataList frames without changing their appearance on other pages. Native detail tables scroll within focusable, labeled regions on narrow screens. Following rounds 4–7 feedback, the custom `Combobox` beside Selected Run and its phase badge is select-only: show all four options without a search field. Overview is first/default, followed by Checkpoints, Failures and Network. The trigger uses the approved gold colors in a compact heading-row treatment: 30px desktop height, content-sized width with a 112px minimum, 8px type, 12px arrow, 6px corners and a 2px lower shadow. A 1px press retains the short eased rebound. Coarse-pointer devices retain a 44px touch target. Reduced motion disables the transition. Preserve arrow/Home/End/Enter/Space selection, Escape/outside dismissal, Tab navigation, trigger focus and selected view on refresh. Keep the compact platinum popup centered beneath the trigger, clamped to viewport edges when needed. Option labels match the trigger’s 8px type and are centered independently of the checkmark; retain the gold checkmark and 44px option targets. The active row’s left gold marker is only 40% of the row height and vertically centered, rather than spanning the whole edge. The popup portals to the body, stays within the viewport, repositions on scroll/resize and cleans up listeners. The separate run picker and shell header navigation retain their current behavior.

Preserve the ten-run request bound, selected run/panel on refresh, controlled panel callbacks and adapter boundaries. The summary must reflect the selected run while detail is loading. Keep provenance visible and expose loading/empty/error notices with status/alert semantics. Do not add a duplicate snapshot or implement the deferred shine. Preserve this approved reference when working on later pages; the local-main commit workflow and human review gates continue.

## Approved Risk library (UI-06)

The owner approved UI-06 round 1 on 2026-12-05. Scope the topic-discovery treatment to `observatory-theme risk-library`. The approved article uses its separate `risk-article` root; do not apply library topic-row rules to reading content. Use a visible pixel library heading, provenance and a quiet topic/draft count. Retain the controlled shell filter without duplication; standalone use gets a 44px local filter. Refresh uses the existing pixel glyph and 44px ghost control.

Keep available and planned topics explicit. Use open sections with quiet top rules, a gold shield/open action for the draft article, readable platinum topic titles and compact noninteractive Coming soon rows. Avoid nested card frames, large empty placeholders, faded-out text, fabricated scores or new article content. On wide screens the available article leads beside the planned-topic list; single filtered results span the available width. Mobile stacks topics in reading order. Scope notice styling to the library; expose loading/empty/error states semantically.

Preserve the existing one-run/ten-ASN/ten-network-type reads, controlled filtering, refresh, article opening and Cards return. Article widgets, reading navigation and long-form content belong to the separate UI-07 review. Keep the local-commit workflow and human feedback gates.

## Approved Risk article (UI-07)

The owner approved UI-07 round 1 on 2026-12-05. Use `observatory-theme risk-article` for the open reading layout, separate from the approved library. Keep short titles/section headings in the pixel font and prose, addresses, example metrics and bibliographic titles in functional fonts. Limit paragraph/list measure to 70ch, retain comfortable line spacing and use quiet separators between sections. Evidence stats, clusters, signals, boundaries and reference links have no nested card frames. Hardcoded dashboard/signal values must say Example data in both demo and normal builds; they do not claim to be the latest observed run.

The desktop reading menu is sticky within its grid column, with 44px rows and a short centered active marker. Compact reading navigation reuses the approved select-only Combobox, portaled into the existing header action slot when available. Retain filtering in the shell/library, section labels, active tracking, hash-free section jumps, reference destinations and Cards return. Scroll margins keep headings beneath the sticky shell; use instant jumps under reduced motion. Unmount the compact selector when switching to desktop navigation so its portaled popup cannot linger. Keep scroll-listener/RAF and popup cleanup. The final section has a viewport-relative minimum height so its heading and active marker can reach the reading anchor without an arbitrary trailing spacer.

Keep numeric fixture values and article Markdown unchanged. The RiskPage no longer needs a duplicate library header/filter while reading or its former `showHeader` option. Keep per-interface feedback gates and local commits without push/PR; the shine remains deferred to UI-16.

## Approved API (UI-08)

The owner approved the API/Guide result on 2026-12-05 after the requested Guide alignment. Scope Docs, Overview and Access to `observatory-theme api-page` and local `api-page.css`; Agent Guide uses its own matching root under UI-09. Use open sections, native definition/ordered lists, quiet rules, short pixel headings, platinum data and the existing 44px pixel refresh control. Standalone panel navigation uses approved game-style buttons and selected semantics; the app shell suppresses this duplicate navigation.

Docs remains the default panel. Keep generated OpenAPI/server configuration, lazy Scalar loading, search, operation navigation and request tools. The reference has a named bounded scroll region with viewport-relative height instead of an 820px minimum. Adapt Scalar's documented CSS variables to the carbon/gold palette and functional fonts, preserving its technical controls and internal layout. Loading and failure messages expose status/alert semantics without decorative frames.

Commercial preview labels distinguish available public documentation from proposed keys, billing, pricing and service targets. Do not add nonfunctional signup or purchase controls. Keep one-run/six-ASN reads and refresh behavior. Snapshot signals retain demo/observed provenance; loading, empty and failure values use dashes instead of invented fallback numbers. Lead ASN share is explicitly a share of the six-ASN sample, not a network-wide claim. Keep prices/targets in proposal sections. No API adapter or dependency change is part of this slice.

## Approved Agent Guide (UI-09)

The owner approved UI-09 round 1 on 2026-12-05 after requesting matching styling during API review. Use `observatory-theme agent-guide-page` with local CSS: open framing, the same pixel title size as API, functional Markdown text, platinum icons and a gold Copy action. Refresh, Copy and the native Raw link retain 44px targets; use the existing button variants/data attributes for the link. Keep the Copy control wide enough that Copied does not shift the adjacent link. Clipboard/external-link glyphs extend the existing decorative pixel family without changing older icons.

Preserve exact Markdown from the canonical API guide and its frontend symlink, HTTP/demo adapters and Raw destination. The named keyboard-focusable source region soft-wraps long lines/URLs for phones while copying the original string unchanged. Do not introduce a Markdown parser or execute content. Loading/empty/fetch failures and clipboard failures expose status/alert feedback; a clipboard failure retains readable content and Raw access. Clear the copied-state timeout on refresh and unmount. Keep per-interface feedback gates and the local-commit workflow; the UI-16 shine remains deferred.

## Connection candidate (UI-10)

UI-10 awaits human review. Scope the open form and response to `observatory-theme connection-page`. Use the same pixel title, short gold section heading and game-style submit control; keep addresses, service names/flags, user agents and numeric values functional. Retain the native labeled text input/form and callbacks without adding frontend address/protocol parsing. The input hint describes host/port and bracketed IPv6. Pending submission is disabled and guarded; ready/pending/failed/response-received states use text plus restrained square color markers. A handshake response does not imply a persistent connected session. Browser mock versus real desktop behavior is stated explicitly.

Keep the six-field DataList contract, with open rows scoped only to Connection. Empty named services say None reported while raw flags remain intact. App owns the handshake error alongside existing loading/result state; clear it on retry and show failure inline as well as in existing events. Preserve adapter calls and logging.

Connection opts into the matching session-log theme with `observatory={selectedPage === "connection"}`. Other peer pages keep the default appearance until their reviews. The shared log retains toggle/clear callbacks, event order/counts/severity and bounds; use open rows, pixel terminal/trash/disclosure glyphs, 44px actions and a named focusable events region. Keep log padding aligned with page content and omit the duplicate summary chevron on phones. Do not broaden the theme opt-in before the next page is reviewed. Commit locally and wait for UI-10 approval before UI-11; no UI-16 shine yet.

## Deferred activation shine (UI-16)

The owner requested a smooth, one-time retro gold-coin glint after activating buttons or interactive icons. It is scheduled as the final review item in the [execution plan](../design_docs/BNDD-0017/implementation-plan.md#phase-5-final-interaction-polish); do not implement it during intervening page work. Preserve the current effects until that separately reviewed polish. The future effect must support native keyboard/touch activation, avoid loops/double effects and omit moving shine under reduced motion.

## Source and assets

The initial adaptation used inspected [8bitcn card/button source](https://github.com/theorcdev/8bitcn-ui/tree/9642217f41d66d5410cc3fb54a4d582c14bd8d18/components/ui/8bit), revision `9642217f41d66d5410cc3fb54a4d582c14bd8d18`. The owner's first feedback removed the repeated stepped borders in favor of open sections and softer game-style buttons. Preserve the restrained carbon/gold palette, functional typography and existing native contracts. The MIT notice remains at `public/licenses/8bitcn.txt`.

`components.json` registers `@8bitcn` at `https://www.8bitcn.com/r/{name}.json`; inspect source and dependencies before importing another component. No package installation was needed for the pilot.

UI-05 round 2's native Select adaptation was rejected by the owner. Round 3 inspected the actual [Combo Box reference](https://www.8bitcn.com/docs/components/combo-box), [registry source](https://www.8bitcn.com/r/combo-box.json) and [example at revision `9642217f`](https://github.com/theorcdev/8bitcn-ui/blob/9642217f41d66d5410cc3fb54a4d582c14bd8d18/components/examples/combobox.tsx). The local combobox adapts its custom popup, rows and pixel checkmark; round 4 removes search at the owner's request. It uses existing React/portal primitives and self-hosted font instead of installing the upstream Command/Popover stack or requesting a remote font. The unused native `Select` primitive was removed. The current trigger's requested press/rebound is scoped to this control; the one-shot shine remains deferred to UI-16.

Press Start 2P is a self-hosted 12,512-byte Latin WOFF2 with its SIL OFL notice in `public/licenses/press-start-2p.txt`. Unsupported scripts fall back to the mono stack. SHA-256: `afec86997fdaf54af1f59358fa2c1e2a0f1d04146edad18e5cd141d0384a7548`.

The globe renderer, APIs, runtime adapters, shared shell and other pages keep their current behavior. R3F, education libraries and new global state are later work. CSS reduced-motion treatment is scoped; the existing canvas renderer's animation lifecycle remains part of the later renderer evaluation.
