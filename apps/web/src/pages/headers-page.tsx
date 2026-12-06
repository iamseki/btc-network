import { useEffect, useState } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { PeerRequestProgress } from "@/components/ui/peer-request-progress";
import { PixelIcon } from "@/components/ui/pixel-icon";

import type { LastBlockHeightProgress, LastBlockHeightResult } from "../lib/api/types";

import "./headers-page.css";

export type HeadersPageProps = {
  node: string;
  lastBlockHeight: LastBlockHeightResult | null;
  lastBlockHeightProgress?: LastBlockHeightProgress | null;
  isLoadingLastBlockHeight?: boolean;
  error?: string | null;
  onGetLastBlockHeight?: () => void;
};

export function HeadersPage({
  node,
  lastBlockHeight,
  lastBlockHeightProgress = null,
  isLoadingLastBlockHeight = false,
  error,
  onGetLastBlockHeight,
}: HeadersPageProps) {
  const [loadingElapsedMs, setLoadingElapsedMs] = useState(0);

  useEffect(() => {
    if (!isLoadingLastBlockHeight) {
      setLoadingElapsedMs(0);
      return;
    }
    const startedAt = Date.now();
    setLoadingElapsedMs(0);
    const intervalId = window.setInterval(() => setLoadingElapsedMs(Date.now() - startedAt), 1000);
    return () => window.clearInterval(intervalId);
  }, [isLoadingLastBlockHeight]);

  const progress = lastBlockHeightProgress;
  const previousSnapshot = isLoadingLastBlockHeight || Boolean(error);
  const differentNode = lastBlockHeight?.node && lastBlockHeight.node !== node;

  return (
    <section className="observatory-theme chain-height-page min-w-0 space-y-8" data-page="chain-height" aria-labelledby="chain-height-title">
      <header className="space-y-3">
        <Badge variant="muted">Chain scan</Badge>
        <h1 id="chain-height-title" className="chain-height-title">Chain Height</h1>
        <p className="max-w-2xl text-sm leading-6 text-muted-foreground">Inspect the peer’s best-known block height and the hash that anchors it.</p>
        <p className="text-xs leading-5 text-muted-foreground">Browser builds replay mock scan data over five seconds. Real peer scans run in the desktop app.</p>
      </header>

      <section className="observatory-section space-y-5" aria-labelledby="chain-height-scan-title" aria-busy={isLoadingLastBlockHeight}>
        <div className="flex items-center justify-between gap-4">
          <h2 id="chain-height-scan-title" className="chain-height-section-title">Scan</h2>
          <Button type="button" className="chain-height-action" disabled={isLoadingLastBlockHeight || !onGetLastBlockHeight} onClick={onGetLastBlockHeight} aria-label={isLoadingLastBlockHeight ? "Fetching..." : "Fetch Last Block Height"}>
            <PixelIcon name="height" className="size-4 shrink-0" />
            {isLoadingLastBlockHeight ? "Fetching..." : "Fetch Height"}
          </Button>
        </div>

        {isLoadingLastBlockHeight ? (
          <div className="space-y-5">
            <PeerRequestProgress label="Chain height scan in progress" message={describeChainHeightPhase(progress?.phase)} />
            <p className="font-mono text-xs tabular-nums text-muted-foreground">Active for {Math.floor(loadingElapsedMs / 1000)}s.</p>
            {progress?.node && progress.node !== node ? <p className="chain-height-source text-xs text-muted-foreground">Scanning <span className="font-mono text-platinum">{progress.node}</span></p> : null}
            <dl className="chain-height-metrics grid gap-6 sm:grid-cols-3">
              <Metric label="Headers seen" value={progress?.headersSeen ?? "—"} />
              <Metric label="Rounds" value={progress?.roundsCompleted ?? "—"} />
              <Metric label="Last batch" value={progress?.lastBatchCount ?? "—"} />
            </dl>
            {progress?.bestBlockHash ? <div className="space-y-2"><p className="chain-height-label">Latest scan hash</p><p className="break-all font-mono text-sm text-platinum">{progress.bestBlockHash}</p></div> : null}
            <a className="inline-flex min-h-11 items-center text-xs leading-5 text-platinum underline decoration-border underline-offset-4 hover:text-primary" href="https://btcinformation.org/en/developer-guide#headers-first" target="_blank" rel="noreferrer">Read more: Bitcoin headers-first sync</a>
          </div>
        ) : null}
        {error ? <p role="alert" className="chain-height-notice text-sm leading-6 text-destructive">Chain height fetch failed: {error}</p> : null}
      </section>

      <section className="observatory-section space-y-5" aria-labelledby="chain-height-snapshot-title">
        <h2 id="chain-height-snapshot-title" className="chain-height-section-title">Tip snapshot</h2>
        {lastBlockHeight ? (
          <div className="space-y-6">
            {previousSnapshot || differentNode ? <p className="chain-height-source text-xs leading-5 text-muted-foreground">{previousSnapshot ? "Previous snapshot" : "Snapshot from"}{lastBlockHeight.node ? <> · <span className="font-mono text-platinum">{lastBlockHeight.node}</span></> : null}</p> : null}
            <dl className="chain-height-metrics grid gap-6 sm:grid-cols-3">
              <Metric label="Height" value={lastBlockHeight.height} prominent />
              <Metric label="Rounds" value={lastBlockHeight.rounds} />
              <Metric label="Elapsed" value={`${lastBlockHeight.elapsedMs} ms`} />
              {!previousSnapshot && progress?.phase === "completed" ? <Metric label="Last batch" value={progress.lastBatchCount} /> : null}
            </dl>
            <div className="space-y-2">
              <p className="chain-height-label">Best block hash</p>
              <p className="break-all font-mono text-sm text-platinum">{lastBlockHeight.bestBlockHash ?? "Not reported"}</p>
            </div>
            {!previousSnapshot ? <p role="status" className="sr-only">Tip snapshot updated.</p> : null}
          </div>
        ) : <p className="text-sm leading-6 text-muted-foreground">{isLoadingLastBlockHeight ? "No completed snapshot yet." : error ? "No snapshot received. Check the node and session log, then retry." : "Fetch the current chain height for this peer."}</p>}
      </section>
    </section>
  );
}

function Metric({ label, value, prominent = false }: { label: string; value: string | number; prominent?: boolean }) {
  return <div className="min-w-0"><dt className="chain-height-label">{label}</dt><dd className={`mt-2 break-all font-mono tabular-nums ${prominent ? "text-3xl text-platinum-strong" : "text-base text-platinum"}`}>{value}</dd></div>;
}

function describeChainHeightPhase(phase: LastBlockHeightProgress["phase"] | undefined): string {
  switch (phase) {
    case "connecting": return "Connecting to peer";
    case "handshaking": return "Negotiating handshake";
    case "requesting_headers": return "Scanning headers";
    case "completed": return "Finishing scan";
    default: return "Starting scan";
  }
}
