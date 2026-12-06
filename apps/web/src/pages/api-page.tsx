import { Suspense, lazy, useEffect, useState } from "react";

import { DataProvenance } from "@/components/visualization/data-provenance";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { PixelIcon, type PixelIconName } from "@/components/ui/pixel-icon";
import type { BtcAppClient } from "@/lib/api/client";
import { getDocsUiConfig, getOpenApiDocument } from "@/lib/api/docs-http";
import type { AsnNodeCountItem, CrawlRunListItem, DocsUiConfig } from "@/lib/api/types";
import { isDemoModeEnabled } from "@/lib/runtime-config";
import { AgentGuidePage } from "./agent-guide-page";

import "./api-page.css";

export type ApiPanel = "overview" | "access" | "docs" | "agent-guide";

const ScalarApiReference = lazy(async () => {
  const module = await import("@scalar/api-reference-react");
  return { default: module.ApiReferenceReact };
});

type ApiPageProps = {
  client: BtcAppClient;
  activePanel?: ApiPanel;
  onPanelChange?: (panel: ApiPanel) => void;
  showPanelNav?: boolean;
};

export function ApiPage({
  client,
  activePanel: controlledActivePanel,
  onPanelChange,
  showPanelNav = true,
}: ApiPageProps) {
  const [latestRun, setLatestRun] = useState<CrawlRunListItem | null>(null);
  const [asnRows, setAsnRows] = useState<AsnNodeCountItem[]>([]);
  const [internalActivePanel, setInternalActivePanel] = useState<ApiPanel>("docs");
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [docsUiConfig, setDocsUiConfig] = useState<DocsUiConfig | null>(null);
  const [openApiDocument, setOpenApiDocument] = useState<Record<string, unknown> | null>(null);
  const [isDocsLoading, setIsDocsLoading] = useState(false);
  const [docsError, setDocsError] = useState<string | null>(null);

  const activePanel = controlledActivePanel ?? internalActivePanel;

  useEffect(() => {
    void refreshPreview();
  }, []);

  useEffect(() => {
    if (activePanel !== "docs" || openApiDocument !== null) {
      return;
    }

    let cancelled = false;
    async function loadDocs() {
      setIsDocsLoading(true);
      setDocsError(null);

      try {
        const nextDocsUiConfig = await getDocsUiConfig();
        const nextOpenApiDocument = await getOpenApiDocument(nextDocsUiConfig.openapiUrl, {
          baseServerUrl: nextDocsUiConfig.baseServerUrl,
        });

        if (!cancelled) {
          setDocsUiConfig(nextDocsUiConfig);
          setOpenApiDocument(nextOpenApiDocument);
        }
      } catch (nextError) {
        if (!cancelled) {
          setDocsError(nextError instanceof Error ? nextError.message : String(nextError));
        }
      } finally {
        if (!cancelled) {
          setIsDocsLoading(false);
        }
      }
    }

    void loadDocs();

    return () => {
      cancelled = true;
    };
  }, [activePanel, openApiDocument]);

  function selectPanel(panel: ApiPanel) {
    onPanelChange?.(panel);
    if (controlledActivePanel === undefined) {
      setInternalActivePanel(panel);
    }
  }

  async function refreshPreview() {
    setIsLoading(true);
    setError(null);

    try {
      const [runs, nextAsnRows] = await Promise.all([client.listCrawlRuns(1), client.countNodesByAsn(6)]);
      setLatestRun(runs[0] ?? null);
      setAsnRows(nextAsnRows);
    } catch (nextError) {
      setLatestRun(null);
      setAsnRows([]);
      setError(nextError instanceof Error ? nextError.message : String(nextError));
    } finally {
      setIsLoading(false);
    }
  }

  const leadAsn = asnRows[0] ?? null;
  const visibleVerifiedNodes = asnRows.reduce((sum, row) => sum + row.verifiedNodes, 0);
  const asnConcentrationPct =
    visibleVerifiedNodes > 0 && leadAsn ? (leadAsn.verifiedNodes / visibleVerifiedNodes) * 100 : null;
  const snapshotWindowMs = latestRun
    ? Math.max(0, Date.parse(latestRun.lastCheckpointedAt) - Date.parse(latestRun.startedAt))
    : null;
  const overviewSignals = [
    {
      label: "Verification yield",
      value: latestRun ? `${latestRun.successPct.toFixed(2)}%` : "—",
      detail: latestRun
        ? `${latestRun.successfulHandshakes.toLocaleString()} successful handshakes in the latest run`
        : "No run available",
    },
    {
      label: "Lead ASN share",
      value: asnConcentrationPct !== null ? `${asnConcentrationPct.toFixed(1)}%` : "—",
      detail: leadAsn
        ? `${leadAsn.asnOrganization ?? "Unknown ASN"} · share of the six-ASN sample`
        : "No ASN sample available",
    },
    {
      label: "Tracked endpoints",
      value: latestRun ? latestRun.uniqueNodes.toLocaleString() : "—",
      detail: latestRun
        ? `Latest run · ${snapshotWindowMs !== null ? formatDuration(snapshotWindowMs) : "—"} window`
        : "No run available",
    },
  ];
  const useCases = [
    {
      title: "Treasury and custody",
      detail: "Track concentration drift and resilience weakness before internal assumptions become blind spots.",
    },
    {
      title: "Exchange reliability",
      detail: "Watch network quality and snapshot continuity during stressed periods without operating your own crawl stack.",
    },
    {
      title: "Research and compliance",
      detail: "Compare reproducible runs and supporting evidence when teams need to explain why network conditions changed.",
    },
  ];
  const accessSteps: { icon: PixelIconName; title: string; detail: string }[] = [
    { icon: "terminal", title: "Project access", detail: "Proposed project-scoped API keys, with separate credentials for each environment." },
    { icon: "height", title: "Subscription", detail: "Proposed plans for delayed snapshots, historical replay and higher request limits." },
    { icon: "shield", title: "Usage controls", detail: "Planned request logs, quota headers and rate limits to make usage visible." },
  ];
  const pricingRows = [
    { label: "Starter", value: "$99/mo", detail: "Delayed snapshots, a small monthly quota and dashboard access." },
    { label: "Growth", value: "$499/mo", detail: "Higher limits, replay windows, webhook digests and faster refresh." },
    { label: "Enterprise", value: "Custom", detail: "Tailored retention, exports and support expectations." },
  ];
  const panelNav = showPanelNav ? (
    <nav aria-label="API panels" className="api-panel-nav flex flex-wrap gap-2">
      {(["docs", "overview", "access"] as const).map((panel) => (
        <Button
          key={panel}
          type="button"
          variant={activePanel === panel ? "default" : "ghost"}
          size="sm"
          aria-current={activePanel === panel ? "page" : undefined}
          onClick={() => selectPanel(panel)}
        >
          {panel === "docs" ? "Docs" : panel === "overview" ? "Overview" : "Access"}
        </Button>
      ))}
    </nav>
  ) : null;

  if (activePanel === "agent-guide") {
    return <AgentGuidePage />;
  }

  if (activePanel === "docs") {
    return (
      <div className="observatory-theme api-page min-w-0 space-y-6" data-page="api" data-panel="docs">
        {panelNav}
        <EmbeddedApiReference
          docsUiConfig={docsUiConfig}
          openApiDocument={openApiDocument}
          isLoading={isDocsLoading}
          error={docsError}
        />
      </div>
    );
  }

  return (
    <div className="observatory-theme api-page min-w-0 space-y-8" data-page="api" data-panel={activePanel}>
      <header className="flex items-start justify-between gap-4">
        <div className="min-w-0 max-w-2xl space-y-3">
          <Badge variant="muted">Commercial preview</Badge>
          <h1 className="api-title">{activePanel === "overview" ? "Network Risk API" : "API access"}</h1>
          <p className="text-sm leading-6 text-muted-foreground">
            {activePanel === "overview"
              ? "Bitcoin network intelligence for resilience, concentration and verification analysis."
              : "Proposed access and subscriptions for production teams."}
          </p>
        </div>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          aria-label="Refresh API metrics"
          title="Refresh API metrics"
          onClick={() => void refreshPreview()}
          disabled={isLoading}
        >
          <PixelIcon name="refresh" className="size-5 text-platinum" />
        </Button>
      </header>
      {panelNav}
      <p className="api-notice text-sm leading-6 text-muted-foreground">
        Public read-only documentation is available now. Paid plans, API keys and service targets are proposals;
        signup and billing are not available here.
      </p>
      {error ? (
        <p role="alert" className="api-notice text-sm leading-6 text-destructive">
          Analytics unavailable. {error} Preview metrics are unavailable until refresh succeeds.
        </p>
      ) : null}

      {activePanel === "overview" ? (
        <>
          <section aria-labelledby="api-snapshot-title" aria-busy={isLoading} className="observatory-section space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 id="api-snapshot-title" className="api-section-title">Snapshot signals</h2>
              <DataProvenance kind={isDemoModeEnabled() ? "demo" : "observed"} />
            </div>
            {isLoading ? <p role="status" className="text-sm text-muted-foreground">Loading snapshot signals.</p> : null}
            {!isLoading && !error && !latestRun && asnRows.length === 0 ? (
              <p role="status" className="text-sm text-muted-foreground">No crawler observations available yet.</p>
            ) : null}
            <dl className="grid gap-6 sm:grid-cols-3">
              {overviewSignals.map((item) => (
                <div key={item.label} className="min-w-0">
                  <dt className="api-label">{item.label}</dt>
                  <dd className="mt-3 font-mono text-3xl tabular-nums text-platinum-strong">{isLoading ? "—" : item.value}</dd>
                  <dd className="mt-2 text-xs leading-5 text-muted-foreground">{isLoading ? "Awaiting snapshot" : item.detail}</dd>
                </div>
              ))}
            </dl>
          </section>
          <div className="grid gap-8 xl:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
            <section aria-labelledby="api-use-cases-title" className="observatory-section space-y-5">
              <h2 id="api-use-cases-title" className="api-section-title">Built for teams</h2>
              <div className="space-y-6">
                {useCases.map((item) => (
                  <div key={item.title}>
                    <h3 className="api-item-title">{item.title}</h3>
                    <p className="mt-2 text-sm leading-6 text-muted-foreground">{item.detail}</p>
                  </div>
                ))}
              </div>
            </section>
            <section aria-labelledby="api-launch-title" className="observatory-section space-y-5">
              <h2 id="api-launch-title" className="api-section-title">Launch proposal</h2>
              <dl className="grid gap-6 sm:grid-cols-2">
                <CommercialMetric label="API surface" value="Analytics-first" detail="Crawl runs, latest-run distributions and verified node inventory." />
                <CommercialMetric label="Availability target" value="99.95%" detail="Proposed regional read target; no commercial SLA is offered yet." />
                <CommercialMetric label="Publish target" value="Under 90s" detail="Proposed publication latency, not a measured service guarantee." />
                <CommercialMetric label="Retention" value="Replay + deltas" detail="Planned historical comparisons alongside snapshot reads." />
              </dl>
            </section>
          </div>
        </>
      ) : (
        <>
          <section aria-labelledby="api-access-title" className="observatory-section space-y-5">
            <h2 id="api-access-title" className="api-section-title">Planned access</h2>
            <ol className="grid gap-6 md:grid-cols-3">
              {accessSteps.map((item, index) => (
                <li key={item.title} className="min-w-0">
                  <div className="mb-3 flex items-center gap-3 text-platinum">
                    <PixelIcon name={item.icon} className="size-6" />
                    <span className="font-mono text-xs text-muted-foreground">0{index + 1}</span>
                  </div>
                  <h3 className="api-item-title">{item.title}</h3>
                  <p className="mt-2 text-sm leading-6 text-muted-foreground">{item.detail}</p>
                </li>
              ))}
            </ol>
          </section>
          <div className="grid gap-8 xl:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
            <section aria-labelledby="api-pricing-title" className="observatory-section space-y-5">
              <h2 id="api-pricing-title" className="api-section-title">Proposed pricing</h2>
              <dl className="divide-y divide-border">
                {pricingRows.map((item) => (
                  <div key={item.label} className="grid grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-3 py-4 first:pt-0 last:pb-0">
                    <dt className="api-item-title">{item.label}</dt>
                    <dd className="font-mono text-lg tabular-nums text-platinum-strong">{item.value}</dd>
                    <dd className="col-span-2 mt-2 text-sm leading-6 text-muted-foreground">{item.detail}</dd>
                  </div>
                ))}
              </dl>
            </section>
            <section aria-labelledby="api-controls-title" className="observatory-section space-y-5">
              <h2 id="api-controls-title" className="api-section-title">Planned controls</h2>
              <dl className="grid gap-6 sm:grid-cols-2">
                <CommercialMetric label="API keys" value="Project-scoped" detail="Separate credentials for each environment." />
                <CommercialMetric label="Rate limits" value="Quota headers" detail="Visible request limits and reset windows." />
                <CommercialMetric label="Billing" value="Monthly plans" detail="Proposed subscriptions with clear quotas." />
                <CommercialMetric label="Support" value="Commercial inbox" detail="Response expectations to be defined before launch." />
              </dl>
            </section>
          </div>
        </>
      )}
    </div>
  );
}

function EmbeddedApiReference({
  docsUiConfig,
  openApiDocument,
  isLoading,
  error,
}: {
  docsUiConfig: DocsUiConfig | null;
  openApiDocument: Record<string, unknown> | null;
  isLoading: boolean;
  error: string | null;
}) {
  return (
    <>
      <header className="space-y-3">
        <div className="flex flex-wrap items-center gap-4">
          <h1 className="api-title">API reference</h1>
          {docsUiConfig ? <Badge variant="muted">{docsUiConfig.version}</Badge> : null}
          <Badge variant="muted">Generated OpenAPI</Badge>
        </div>
        {docsUiConfig ? <p className="max-w-3xl text-sm leading-6 text-muted-foreground">{docsUiConfig.introduction}</p> : null}
      </header>
      {isLoading ? <p role="status" className="api-notice text-sm text-muted-foreground">Loading generated API reference.</p> : null}
      {error ? (
        <div role="alert" className="api-notice space-y-2 text-sm leading-6 text-destructive">
          <p className="api-section-title">Docs unavailable</p>
          <p>Could not load the embedded API reference: {error}</p>
        </div>
      ) : null}
      {docsUiConfig && openApiDocument ? (
        <section aria-label="Interactive API reference" data-activation-shine="off" className="api-reference panel-scrollbar h-[calc(100svh-12rem)] min-h-[28rem] min-w-0 overflow-auto overscroll-contain border-t border-border">
          <Suspense fallback={<p role="status" className="py-5 text-sm text-muted-foreground">Loading interactive reference shell.</p>}>
            <ScalarApiReference
              configuration={{
                _integration: "react",
                title: docsUiConfig.title,
                content: openApiDocument,
                baseServerURL: docsUiConfig.baseServerUrl ?? undefined,
                theme: "none",
                layout: "modern",
                withDefaultFonts: false,
                showSidebar: true,
                darkMode: true,
              }}
            />
          </Suspense>
        </section>
      ) : null}
    </>
  );
}

function CommercialMetric({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <div className="min-w-0">
      <dt className="api-label">{label}</dt>
      <dd className="mt-2 font-mono text-sm text-platinum">{value}</dd>
      <dd className="mt-2 text-xs leading-5 text-muted-foreground">{detail}</dd>
    </div>
  );
}

function formatDuration(durationMs: number): string {
  const totalSeconds = Math.max(0, Math.floor(durationMs / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return minutes === 0 ? `${seconds}s` : `${minutes}m ${seconds}s`;
}
