import { useRef, type FormEvent } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataList } from "@/components/ui/data-list";
import { PeerRequestProgress } from "@/components/ui/peer-request-progress";
import { PixelIcon } from "@/components/ui/pixel-icon";
import { TextInput } from "@/components/ui/text-input";

import type { BlockDownloadResult, BlockSummary } from "../lib/api/types";

import "./blocks-page.css";

export type BlocksPageProps = {
  node: string;
  blockHash: string;
  downloadPath: string;
  blockSummary: BlockSummary | null;
  downloadResult: BlockDownloadResult | null;
  isLoadingBlock?: boolean;
  isDownloadingBlock?: boolean;
  blockError?: string | null;
  downloadError?: string | null;
  onBlockHashChange?: (value: string) => void;
  onDownloadPathChange?: (value: string) => void;
  onGetBlock?: () => void | Promise<void>;
  onDownloadBlock?: () => void | Promise<void>;
};

export function BlocksPage({
  blockHash,
  downloadPath,
  blockSummary,
  downloadResult,
  isLoadingBlock = false,
  isDownloadingBlock = false,
  blockError,
  downloadError,
  onBlockHashChange,
  onDownloadPathChange,
  onGetBlock,
  onDownloadBlock,
}: BlocksPageProps) {
  const hashInput = useRef<HTMLInputElement>(null);

  function handleFetch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isLoadingBlock && event.currentTarget.reportValidity()) void onGetBlock?.();
  }

  function handleDownload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isDownloadingBlock && hashInput.current?.reportValidity()) void onDownloadBlock?.();
  }

  return (
    <section className="observatory-theme blocks-page min-w-0 space-y-8" data-page="blocks" aria-labelledby="blocks-title">
      <header className="space-y-3">
        <Badge variant="muted">Block data</Badge>
        <h1 id="blocks-title" className="blocks-title">Block Explorer</h1>
        <p className="max-w-2xl text-sm leading-6 text-muted-foreground">Inspect a block or save its raw Bitcoin blk record.</p>
        <p className="text-xs leading-5 text-muted-foreground">Browser builds simulate five-second requests and do not write files. Desktop downloads write to the selected host path.</p>
      </header>

      <form aria-labelledby="block-lookup-title" className="observatory-section space-y-5" onSubmit={handleFetch} aria-busy={isLoadingBlock}>
        <div className="flex items-center justify-between gap-4">
          <h2 id="block-lookup-title" className="blocks-section-title">Lookup</h2>
          <Button type="submit" className="blocks-action" disabled={isLoadingBlock || !onGetBlock} aria-label={isLoadingBlock ? "Loading..." : "Fetch Block"}>
            <PixelIcon name="blocks" className="size-4 shrink-0" />
            {isLoadingBlock ? "Loading..." : "Fetch Block"}
          </Button>
        </div>
        <div className="space-y-2">
          <label htmlFor="block-hash" className="blocks-label">Block hash</label>
          <TextInput ref={hashInput} id="block-hash" name="block-hash" value={blockHash} required pattern="[0-9a-fA-F]{64}" title="Use a 64-character hexadecimal block hash." aria-describedby="block-hash-hint" autoCapitalize="none" autoCorrect="off" spellCheck={false} className="h-11 min-w-0 rounded-lg bg-transparent shadow-none" onChange={event => onBlockHashChange?.(event.target.value)} />
          <p id="block-hash-hint" className="text-xs leading-5 text-muted-foreground">64 hexadecimal characters. Fetch and download both use this hash.</p>
        </div>
        {isLoadingBlock ? <PeerRequestProgress label="Block lookup in progress" message="Waiting for block details." /> : null}
        {blockError ? <p role="alert" className="blocks-notice text-sm leading-6 text-destructive">Block fetch failed: {blockError}</p> : null}
        {blockSummary ? (
          <div className="space-y-6">
            {blockSummary.hash !== blockHash ? <p className="text-xs text-muted-foreground">Result for a previous hash.</p> : null}
            <dl className="grid gap-6 sm:grid-cols-2">
              <BlockMetric label="Transactions" value={blockSummary.txCount} />
              <BlockMetric label="Serialized size" value={blockSummary.serializedSize} />
            </dl>
            <DataList className="blocks-details" items={[{ label: "Hash", value: blockSummary.hash }, { label: "Coinbase detected", value: blockSummary.coinbaseTxDetected ? "yes" : "no" }]} />
            {!isLoadingBlock && !blockError ? <p role="status" className="sr-only">Block summary updated.</p> : null}
          </div>
        ) : !isLoadingBlock && !blockError ? <p className="text-sm text-muted-foreground">No block loaded yet.</p> : null}
      </form>

      <form aria-labelledby="block-download-title" className="observatory-section space-y-5" onSubmit={handleDownload} aria-busy={isDownloadingBlock}>
        <div className="flex items-center justify-between gap-4">
          <h2 id="block-download-title" className="blocks-section-title">Download</h2>
          <Button type="submit" variant="secondary" className="blocks-action" disabled={isDownloadingBlock || !onDownloadBlock} aria-label={isDownloadingBlock ? "Downloading..." : "Download Block to Host Path"}>
            <PixelIcon name="download" className="size-4 shrink-0" />
            {isDownloadingBlock ? "Downloading..." : "Download Block"}
          </Button>
        </div>
        <div className="space-y-2">
          <label htmlFor="download-path" className="blocks-label">Host download path</label>
          <TextInput id="download-path" name="download-path" value={downloadPath} aria-describedby="block-path-hint" autoCapitalize="none" autoCorrect="off" spellCheck={false} className="h-11 min-w-0 rounded-lg bg-transparent shadow-none" onChange={event => onDownloadPathChange?.(event.target.value)} />
          <p id="block-path-hint" className="text-xs leading-5 text-muted-foreground">Destination on the desktop host, using the suggested filename or your own path.</p>
        </div>
        {isDownloadingBlock ? <PeerRequestProgress label="Block download in progress" message="Waiting for the block record." /> : null}
        {downloadError ? <p role="alert" className="blocks-notice text-sm leading-6 text-destructive">Block download failed: {downloadError}</p> : null}
        {downloadResult ? (
          <div className="space-y-6">
            {downloadResult.hash !== blockHash ? <p className="text-xs text-muted-foreground">Result for a previous hash.</p> : null}
            <dl><BlockMetric label="Raw bytes" value={downloadResult.rawBytes} /></dl>
            <DataList className="blocks-details" items={[{ label: "Hash", value: downloadResult.hash }, { label: "Output path", value: downloadResult.outputPath }]} />
            {!isDownloadingBlock && !downloadError ? <p role="status" className="sr-only">Download result updated.</p> : null}
          </div>
        ) : !isDownloadingBlock && !downloadError ? <p className="text-sm text-muted-foreground">No block downloaded yet.</p> : null}
      </form>
    </section>
  );
}

function BlockMetric({ label, value }: { label: string; value: number }) {
  return <div className="min-w-0"><dt className="blocks-label">{label}</dt><dd className="mt-2 font-mono text-2xl tabular-nums text-platinum-strong">{value}</dd></div>;
}
