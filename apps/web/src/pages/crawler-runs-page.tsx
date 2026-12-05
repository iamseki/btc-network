import { useEffect, useState } from "react";

import {
  AnalyticsHeaderStat,
  AnalyticsPanelButton,
} from "@/components/analytics/page-primitives";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { DataList } from "@/components/ui/data-list";
import { PixelIcon } from "@/components/ui/pixel-icon";
import { SectionHeading } from "@/components/ui/section-heading";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { DataProvenance } from "@/components/visualization/data-provenance";
import type { BtcAppClient } from "@/lib/api/client";
import type { CrawlRunDetail, CrawlRunListItem } from "@/lib/api/types";
import { isDemoModeEnabled } from "@/lib/runtime-config";

import "./crawler-runs-page.css";

export type CrawlerRunsPanel = "overview" | "checkpoints" | "failures" | "network";

type CrawlerRunsPageProps = {
  client: BtcAppClient;
  activePanel?: CrawlerRunsPanel;
  onPanelChange?: (panel: CrawlerRunsPanel) => void;
  showPanelNav?: boolean;
};

export function CrawlerRunsPage({
  client,
  activePanel: controlledActivePanel,
  onPanelChange,
  showPanelNav = true,
}: CrawlerRunsPageProps) {
  const demoMode = isDemoModeEnabled();
  const [runs, setRuns] = useState<CrawlRunListItem[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<CrawlRunDetail | null>(null);
  const [internalActivePanel, setInternalActivePanel] = useState<CrawlerRunsPanel>("overview");
  const [isLoadingRuns, setIsLoadingRuns] = useState(true);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);
  const [runsError, setRunsError] = useState<string | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);

  const activePanel = controlledActivePanel ?? internalActivePanel;

  useEffect(() => {
    void refreshRuns();
  }, []);

  function selectPanel(panel: CrawlerRunsPanel) {
    onPanelChange?.(panel);
    if (controlledActivePanel === undefined) {
      setInternalActivePanel(panel);
    }
  }

  async function refreshRuns(preferredRunId?: string) {
    setIsLoadingRuns(true);
    setRunsError(null);

    try {
      const nextRuns = await client.listCrawlRuns(10);
      setRuns(nextRuns);

      const nextSelectedRunId =
        preferredRunId && nextRuns.some((run) => run.runId === preferredRunId)
          ? preferredRunId
          : nextRuns[0]?.runId ?? null;

      setSelectedRunId(nextSelectedRunId);
      setSelectedDetail(null);
      setDetailError(null);

      if (nextSelectedRunId) {
        await loadRunDetail(nextSelectedRunId);
      }
    } catch (error) {
      setRuns([]);
      setSelectedRunId(null);
      setSelectedDetail(null);
      setRunsError(error instanceof Error ? error.message : String(error));
    } finally {
      setIsLoadingRuns(false);
    }
  }

  async function loadRunDetail(runId: string) {
    setIsLoadingDetail(true);
    setDetailError(null);
    setSelectedRunId(runId);

    try {
      const detail = await client.getCrawlRun(runId);
      setSelectedDetail(detail);
    } catch (error) {
      setSelectedDetail(null);
      setDetailError(error instanceof Error ? error.message : String(error));
    } finally {
      setIsLoadingDetail(false);
    }
  }

  const selectedRunSummary =
    selectedDetail?.run.runId === selectedRunId
      ? selectedDetail.run
      : runs.find((run) => run.runId === selectedRunId) ?? null;
  const panelDescription =
    activePanel === "overview"
      ? demoMode
        ? "Inspect the deterministic public snapshot set used in the hosted browser build."
        : "Inspect the latest public snapshot, then open the exact slice you want to review."
      : activePanel === "checkpoints"
        ? "Review recent checkpoint progression for the selected run."
        : activePanel === "failures"
          ? "Inspect the dominant failure mix for the selected run."
          : "Compare network-specific outcomes for the selected run.";
  const headerStats = [
    {
      label: "Selected Run",
      value: selectedRunSummary?.phase ?? "No run selected",
      detail: selectedRunSummary?.runId ?? "No run loaded",
    },
    {
      label: "Visit Success",
      value: selectedRunSummary ? `${selectedRunSummary.successPct.toFixed(2)}%` : "n/a",
      detail: selectedRunSummary
        ? `${selectedRunSummary.successfulHandshakes.toLocaleString()}/${selectedRunSummary.scheduledTasks.toLocaleString()} attempted`
        : "No run loaded",
    },
    {
      label: "Tracked",
      value: selectedRunSummary ? selectedRunSummary.uniqueNodes.toLocaleString() : "n/a",
      detail: selectedRunSummary
        ? `${selectedRunSummary.scheduledPct.toFixed(2)}% scheduled`
        : "No run loaded",
    },
    {
      label: "Backlog",
      value: selectedRunSummary ? selectedRunSummary.unscheduledGap.toLocaleString() : "n/a",
      detail: selectedRunSummary
        ? `${selectedRunSummary.persistedObservationRows.toLocaleString()} persisted rows`
        : "No run loaded",
    },
  ];

  return (
    <Card className="observatory-theme crawler-runs-page min-w-0" data-page="crawler-runs">
      <CardContent className="space-y-6 p-3 sm:space-y-8 sm:p-6">
        <SectionHeading
          eyebrow="Network Analytics"
          title="Crawler Runs"
          titleAccessory={<DataProvenance kind={demoMode ? "demo" : "observed"} />}
          description={panelDescription}
          actions={
            <div className="flex w-full flex-wrap items-center justify-end gap-2 sm:w-auto">
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label="Refresh crawler runs"
                title="Refresh crawler runs"
                onClick={() => void refreshRuns(selectedRunId ?? undefined)}
                disabled={isLoadingRuns || isLoadingDetail}
              >
                <PixelIcon name="refresh" className="text-platinum" />
              </Button>
            </div>
          }
        />

        <section className="grid grid-cols-2 gap-x-6 gap-y-5 border-b border-border pb-6 sm:grid-cols-4" aria-label="Selected run summary">
          {headerStats.map((stat) => (
            <AnalyticsHeaderStat key={stat.label} label={stat.label} value={stat.value} detail={stat.detail} />
          ))}
        </section>

        <div className="grid min-w-0 gap-8 xl:grid-cols-[minmax(0,0.8fr)_minmax(0,1.2fr)]">
          <section className="min-w-0 space-y-4" aria-label="Latest crawler runs">
            <div className="flex items-center gap-3">
              <h2 className="font-display text-[10px] leading-5 text-primary">
                Latest Runs
              </h2>
              <Badge variant="muted">{runs.length} loaded</Badge>
            </div>

            {isLoadingRuns ? (
              <StatusPanel
                message={
                  demoMode
                    ? "Loading recent crawler runs from the embedded demo dataset."
                    : "Loading recent crawler runs from the analytics API."
                }
              />
            ) : runsError ? (
              <StatusPanel tone="error" message={`Crawler runs failed to load: ${runsError}`} />
            ) : runs.length === 0 ? (
              <StatusPanel
                message={
                  demoMode ? "No demo crawler runs are configured." : "No crawler runs persisted yet."
                }
              />
            ) : (
              <div className="divide-y divide-border">
                {runs.map((run) => {
                  const isSelected = run.runId === selectedRunId;

                  return (
                    <button
                      key={run.runId}
                      type="button"
                      aria-label={`Select run ${run.runId}`}
                      aria-pressed={isSelected}
                      className={
                        isSelected
                          ? "block min-h-11 w-full cursor-pointer rounded-lg bg-primary/5 px-2 py-4 text-left outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset"
                          : "block min-h-11 w-full cursor-pointer rounded-lg px-2 py-4 text-left transition-colors outline-none hover:bg-muted/35 focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset"
                      }
                      onClick={() => void loadRunDetail(run.runId)}
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 flex-1">
                          <p className="flex items-start gap-2 break-all font-mono text-xs text-platinum">
                            <PixelIcon name="chevronRight" className={`size-4 shrink-0 ${isSelected ? "text-primary" : "text-platinum"}`} />
                            {run.runId}
                          </p>
                          <p className="mt-1 text-[11px] text-muted-foreground">
                            {formatTimestamp(run.lastCheckpointedAt)}
                          </p>
                        </div>
                        <Badge data-phase={run.phase} variant={phaseBadgeVariant(run.phase)}>{run.phase}</Badge>
                      </div>
                      <div className="mt-3 grid grid-cols-3 gap-2">
                        <RunMetric label="Tracked" value={run.uniqueNodes.toLocaleString()} />
                        <RunMetric label="Attempted" value={run.scheduledTasks.toLocaleString()} />
                        <RunMetric label="Success" value={`${run.successPct.toFixed(2)}%`} />
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </section>

          <section className="min-w-0 space-y-4" aria-label="Selected crawler run detail">
            <div className="flex items-center gap-3">
              <h2 className="font-display text-[10px] leading-5 text-primary">
                Selected Run
              </h2>
              <Badge data-phase={selectedRunSummary?.phase} variant="muted">
                {selectedRunSummary ? selectedRunSummary.phase : "No run selected"}
              </Badge>
            </div>

            {isLoadingDetail ? (
              <StatusPanel message="Loading run detail and checkpoint history." />
            ) : detailError ? (
              <StatusPanel tone="error" message={`Run detail failed to load: ${detailError}`} />
            ) : selectedDetail ? (
              <div className="space-y-6">
                <div>
                  <div className="flex flex-wrap items-center gap-3">
                    <p className="break-all font-mono text-sm text-foreground">
                      {selectedDetail.run.runId}
                    </p>
                    <Badge variant="muted">
                      {formatTimestamp(selectedDetail.run.lastCheckpointedAt)}
                    </Badge>
                  </div>
                </div>

                {showPanelNav ? (
                  <div className="flex flex-wrap gap-2">
                    <AnalyticsPanelButton
                      label="Overview"
                      selected={activePanel === "overview"}
                      onClick={() => selectPanel("overview")}
                    />
                    <AnalyticsPanelButton
                      label="Checkpoints"
                      selected={activePanel === "checkpoints"}
                      onClick={() => selectPanel("checkpoints")}
                    />
                    <AnalyticsPanelButton
                      label="Failures"
                      selected={activePanel === "failures"}
                      onClick={() => selectPanel("failures")}
                    />
                    <AnalyticsPanelButton
                      label="Network"
                      selected={activePanel === "network"}
                      onClick={() => selectPanel("network")}
                    />
                  </div>
                ) : null}

                {activePanel === "overview" ? (
                  <DataList
                    className="run-detail-list"
                    items={[
                      { label: "Started", value: formatTimestamp(selectedDetail.run.startedAt) },
                      {
                        label: "Last checkpoint",
                        value: formatTimestamp(selectedDetail.run.lastCheckpointedAt),
                      },
                      {
                        label: "Stop reason",
                        value: selectedDetail.run.stopReason ?? "Run still active or not set",
                      },
                      {
                        label: "Failure reason",
                        value: selectedDetail.run.failureReason ?? "No terminal failure recorded",
                      },
                      {
                        label: "Attempted nodes",
                        value: selectedDetail.run.scheduledTasks.toLocaleString(),
                      },
                      {
                        label: "Successful visits",
                        value: selectedDetail.run.successfulHandshakes.toLocaleString(),
                      },
                      {
                        label: "Failed visits",
                        value: selectedDetail.run.failedTasks.toLocaleString(),
                      },
                      {
                        label: "Unscheduled gap",
                        value: selectedDetail.run.unscheduledGap.toLocaleString(),
                      },
                    ]}
                  />
                ) : null}

                {activePanel === "checkpoints" ? (
                  <DetailTable
                    title="Recent Checkpoints"
                    columns={["Phase", "Checkpointed", "Scheduled", "Failed"]}
                    rows={selectedDetail.checkpoints.map((checkpoint) => [
                      checkpoint.phase,
                      formatTimestamp(checkpoint.checkpointedAt),
                      checkpoint.scheduledTasks.toLocaleString(),
                      checkpoint.failedTasks.toLocaleString(),
                    ])}
                    emptyMessage="No checkpoints were returned for this run."
                  />
                ) : null}

                {activePanel === "failures" ? (
                  <DetailTable
                    title="Failure Mix"
                    columns={["Classification", "Observations"]}
                    rows={selectedDetail.failureCounts.map((entry) => [
                      entry.classification,
                      entry.observations.toLocaleString(),
                    ])}
                    emptyMessage="No classified failures were recorded."
                  />
                ) : null}

                {activePanel === "network" ? (
                  <DetailTable
                    title="Network Outcomes"
                    columns={["Network", "Observed", "Verified", "Verified %"]}
                    rows={selectedDetail.networkOutcomes.map((entry) => [
                      entry.networkType,
                      entry.observations.toLocaleString(),
                      entry.verifiedNodes.toLocaleString(),
                      `${entry.verifiedPct.toFixed(2)}%`,
                    ])}
                    emptyMessage="No network outcome rows were recorded."
                  />
                ) : null}
              </div>
            ) : (
              <StatusPanel message="Select a run to inspect its checkpoints and outcome mix." />
            )}
          </section>
        </div>
      </CardContent>
    </Card>
  );
}

function RunMetric({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
        {label}
      </p>
      <p className="mt-1 break-all font-mono text-xs text-platinum">{value}</p>
    </div>
  );
}

function DetailTable({
  title,
  columns,
  rows,
  emptyMessage,
}: {
  title: string;
  columns: string[];
  rows: string[][];
  emptyMessage: string;
}) {
  return (
    <div className="min-w-0 space-y-3">
      <h3 className="font-display text-[10px] leading-5 text-primary">{title}</h3>
      {rows.length === 0 ? (
        <StatusPanel message={emptyMessage} />
      ) : (
        <div className="panel-scrollbar overflow-x-auto" role="region" aria-label={`${title} table`} tabIndex={0}>
          <Table className={columns.length > 2 ? "min-w-[480px]" : "min-w-[260px]"}>
            <caption className="sr-only">Selected run: {title}</caption>
            <TableHeader className="bg-transparent font-display text-[9px] tracking-normal text-platinum">
              <TableRow>
                {columns.map((column) => (
                  <TableHead key={column}>{column}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((row, index) => (
                <TableRow key={`${title}-${index}`}>
                  {row.map((value, valueIndex) => (
                    <TableCell key={`${title}-${index}-${valueIndex}`} className="break-words font-mono text-xs">
                      {value}
                    </TableCell>
                  ))}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}

function StatusPanel({
  message,
  tone = "neutral",
}: {
  message: string;
  tone?: "neutral" | "error";
}) {
  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={
        tone === "error"
          ? "flex items-start gap-3 border-l-2 border-[color:var(--color-chart-5)] px-4 py-3 text-sm text-[color:var(--color-chart-5)]"
          : "flex items-start gap-3 border-l-2 border-border px-4 py-3 text-sm text-muted-foreground"
      }
    >
      <PixelIcon name={tone === "error" ? "shield" : "antenna"} className="shrink-0" />
      <span>{message}</span>
    </div>
  );
}

function formatTimestamp(value: string): string {
  const parsed = new Date(value);

  if (Number.isNaN(parsed.getTime())) {
    return value;
  }

  return parsed.toLocaleString();
}

function phaseBadgeVariant(phase: string): "default" | "muted" {
  return phase === "completed" ? "default" : "muted";
}
