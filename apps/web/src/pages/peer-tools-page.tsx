import { PeerAddressTable } from "@/components/peer-address-table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataList } from "@/components/ui/data-list";
import { PeerRequestProgress } from "@/components/ui/peer-request-progress";
import { PixelIcon } from "@/components/ui/pixel-icon";

import type { AddrResult, PingResult } from "../lib/api/types";

import "./peer-tools-page.css";

export type PeerToolsPageProps = {
  node: string;
  lastPing: PingResult | null;
  lastAddrResult: AddrResult | null;
  isPinging: boolean;
  isGettingAddr?: boolean;
  pingError?: string | null;
  addrError?: string | null;
  onPing: () => void | Promise<void>;
  onGetAddr?: () => void | Promise<void>;
};

export function PeerToolsPage({
  node,
  lastPing,
  lastAddrResult,
  isPinging,
  isGettingAddr = false,
  pingError,
  addrError,
  onPing,
  onGetAddr,
}: PeerToolsPageProps) {
  return (
    <section className="observatory-theme peer-tools-page min-w-0 space-y-8" data-page="peer-tools" aria-labelledby="peer-tools-title">
      <header className="space-y-3">
        <Badge variant="muted">Peer diagnostics</Badge>
        <h1 id="peer-tools-title" className="peer-tools-title">Peer Tools</h1>
        <p className="max-w-2xl text-sm leading-6 text-muted-foreground">Send a ping or request the current peer’s address list.</p>
        <p className="text-xs leading-5 text-muted-foreground">Browser builds use five-second mock responses. Real peer requests run in the desktop app.</p>
      </header>

      <section aria-labelledby="peer-ping-title" className="observatory-section space-y-5" aria-busy={isPinging}>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <h2 id="peer-ping-title" className="peer-tools-section-title">Ping</h2>
          <Button type="button" className="peer-tools-action min-w-36" onClick={() => void onPing()} disabled={isPinging} aria-label={`Ping ${node}`}>
            <PixelIcon name="antenna" className="size-4 shrink-0" />
            {isPinging ? "Pinging..." : "Ping Peer"}
          </Button>
        </div>
        {isPinging ? <PeerRequestProgress label="Ping in progress" message="Waiting for ping response." /> : null}
        {pingError ? <p role="alert" className="peer-tools-notice text-sm leading-6 text-destructive">Ping failed: {pingError}</p> : null}
        {lastPing ? (
          <div className="space-y-4">
            {isPinging || pingError || lastPing.node !== node ? <p className="peer-tools-source text-xs leading-5 text-muted-foreground">{isPinging || pingError ? "Previous result from" : "Result from"} <span className="font-mono text-platinum">{lastPing.node}</span></p> : null}
            <DataList className="peer-ping-result" items={[{ label: "Nonce", value: lastPing.nonce }, { label: "Echoed nonce", value: lastPing.echoedNonce }]} />
            {!isPinging && !pingError ? <p role="status" className="sr-only">Ping result updated.</p> : null}
          </div>
        ) : !isPinging && !pingError ? <p className="text-sm text-muted-foreground">No ping sent yet.</p> : null}
      </section>

      <section aria-labelledby="peer-addresses-title" className="observatory-section space-y-5" aria-busy={isGettingAddr}>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <h2 id="peer-addresses-title" className="peer-tools-section-title">Addresses</h2>
          <Button type="button" variant="secondary" className="peer-tools-action min-w-[11.5rem]" onClick={() => void onGetAddr?.()} disabled={isGettingAddr || !onGetAddr} aria-label={`Fetch Peer Addresses ${node}`}>
            <PixelIcon name="peers" className="size-4 shrink-0" />
            {isGettingAddr ? "Fetching..." : "Fetch Addresses"}
          </Button>
        </div>
        {isGettingAddr ? <PeerRequestProgress label="Address discovery in progress" message="Waiting for peer addresses." /> : null}
        {addrError ? <p role="alert" className="peer-tools-notice text-sm leading-6 text-destructive">Peer address fetch failed: {addrError}</p> : null}
        {lastAddrResult ? (
          <div className="space-y-4">
            {isGettingAddr || addrError || lastAddrResult.node !== node ? <p className="peer-tools-source text-xs leading-5 text-muted-foreground">{isGettingAddr || addrError ? "Previous result from" : "Result from"} <span className="font-mono text-platinum">{lastAddrResult.node}</span></p> : null}
            <PeerAddressTable addresses={lastAddrResult.addresses} />
            {!isGettingAddr && !addrError ? <p role="status" className="sr-only">Peer addresses updated.</p> : null}
          </div>
        ) : !isGettingAddr && !addrError ? <p className="text-sm text-muted-foreground">No address result yet.</p> : null}
      </section>
    </section>
  );
}
