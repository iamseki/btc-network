import { useEffect, useRef, type MouseEvent } from "react";

import type { CrawlRunDetail, LastRunCountryCountItem } from "@/lib/api/types";
import { CrawlerLiveSignal, type CrawlerSignalPlayback } from "./crawler-live-signal";
import { Button } from "./ui/button";
import { PixelIcon } from "./ui/pixel-icon";
import { DataProvenance } from "./visualization/data-provenance";

import "./latest-snapshot-dialog.css";

type LatestSnapshotDialogProps = {
  open: boolean;
  detail: CrawlRunDetail;
  countries: LastRunCountryCountItem[];
  playback: CrawlerSignalPlayback | null;
  demo: boolean;
  onClose: () => void;
  onOpenAnalytics: () => void;
};

export function LatestSnapshotDialog({
  open,
  detail,
  countries,
  playback,
  demo,
  onClose,
  onOpenAnalytics,
}: LatestSnapshotDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const startedOnBackdrop = useRef(false);

  useEffect(() => {
    if (!open) return;
    const dialog = dialogRef.current!;
    const previousOverflow = document.body.style.overflow;
    dialog.showModal();
    document.body.style.overflow = "hidden";
    return () => {
      dialog.close();
      document.body.style.overflow = previousOverflow;
    };
  }, [open]);

  return (
    <dialog
      ref={dialogRef}
      className="observatory-theme snapshot-dialog"
      data-slot="snapshot-dialog"
      aria-labelledby="latest-snapshot-title"
      aria-describedby="latest-snapshot-description"
      onCancel={event => { event.preventDefault(); onClose(); }}
      onPointerDown={event => { startedOnBackdrop.current = isBackdropEvent(event); }}
      onClick={event => {
        if (startedOnBackdrop.current && isBackdropEvent(event)) onClose();
        startedOnBackdrop.current = false;
      }}
    >
      {open ? (
        <>
          <header className="snapshot-dialog-header">
            <div className="flex min-w-0 items-center gap-2 sm:gap-3">
              <PixelIcon name="antenna" className="size-5 shrink-0 text-primary" />
              <h2 id="latest-snapshot-title" className="snapshot-dialog-title">Latest Snapshot</h2>
            </div>
            <Button autoFocus type="button" variant="ghost" size="icon" aria-label="Close latest snapshot preview" onClick={onClose}>
              <PixelIcon name="close" className="size-4" />
            </Button>
          </header>
          <div className="snapshot-dialog-body" role="region" aria-label="Snapshot replay details" tabIndex={0}>
            <div className="space-y-3">
              <DataProvenance kind={demo ? "demo" : "observed"} />
              <p id="latest-snapshot-description" className="text-sm leading-6 text-muted-foreground">
                Checkpoint replay of the latest crawl. This is not a live peer feed.
              </p>
              <div className="space-y-1 font-mono text-xs leading-5 text-platinum">
                <p className="break-all">{detail.run.runId}</p>
                <p className="text-muted-foreground">Last checkpoint: <time dateTime={detail.run.lastCheckpointedAt}>{new Date(detail.run.lastCheckpointedAt).toLocaleString()}</time></p>
              </div>
            </div>
            <CrawlerLiveSignal detail={detail} playback={playback} countries={countries} />
          </div>
          <footer className="snapshot-dialog-footer">
            <p className="snapshot-dialog-note text-xs leading-5 text-muted-foreground">
              {countries.length === 0 ? "No country aggregates available for this snapshot." : "Country totals use representative locations. Individual nodes and peer links are not shown."}
            </p>
            <Button type="button" className="snapshot-dialog-action" aria-label="Open network analytics from snapshot" onClick={onOpenAnalytics}>
              <PixelIcon name="chart" className="size-4 shrink-0" />
              Network Analytics
            </Button>
          </footer>
        </>
      ) : null}
    </dialog>
  );
}

function isBackdropEvent(event: MouseEvent<HTMLDialogElement>) {
  if (event.target !== event.currentTarget) return false;
  const bounds = event.currentTarget.getBoundingClientRect();
  return (
    event.clientX < bounds.left || event.clientX > bounds.right ||
    event.clientY < bounds.top || event.clientY > bounds.bottom
  );
}
