import type { FormEvent } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataList } from "@/components/ui/data-list";
import { PixelIcon } from "@/components/ui/pixel-icon";
import { TextInput } from "@/components/ui/text-input";

import type { HandshakeResult } from "../lib/api/types";

import "./connection-page.css";

export type ConnectionPageProps = {
  node: string;
  lastHandshake: HandshakeResult | null;
  isRunning: boolean;
  error?: string | null;
  onNodeChange: (value: string) => void;
  onHandshake: () => void | Promise<void>;
};

export function ConnectionPage({
  node,
  lastHandshake,
  isRunning,
  error,
  onNodeChange,
  onHandshake,
}: ConnectionPageProps) {
  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isRunning) void onHandshake();
  }

  const state = isRunning ? "pending" : error ? "failed" : "ready";
  const status = isRunning ? "Handshaking" : error ? "Failed" : "Ready";
  const hasResponse = lastHandshake !== null && !isRunning && !error;

  return (
    <section className="observatory-theme connection-page min-w-0 space-y-8" data-page="connection" aria-labelledby="connection-title">
      <header className="space-y-3">
        <Badge variant="muted">Peer session</Badge>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <h1 id="connection-title" className="connection-title">Connection</h1>
          {hasResponse ? (
            <p role="status" className="sr-only">Peer summary updated.</p>
          ) : (
            <p role="status" className="connection-state flex items-center gap-2 font-mono text-xs" data-state={state}>
              <span aria-hidden="true" className="size-1.5 shrink-0" />
              {status}
            </p>
          )}
        </div>
        <p className="max-w-2xl text-sm leading-6 text-muted-foreground">Connect to a peer and inspect its version metadata.</p>
        <p className="text-xs leading-5 text-muted-foreground">Browser builds use mock responses with a five-second preview. Real peer handshakes run in the desktop app.</p>
      </header>

      <form className="observatory-section space-y-3" onSubmit={handleSubmit} aria-busy={isRunning}>
        <label htmlFor="node" className="connection-label">Peer address</label>
        <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto]">
          <TextInput
            id="node"
            name="node"
            value={node}
            className="h-11 min-w-0 rounded-lg bg-transparent shadow-none"
            aria-describedby="connection-node-hint"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            onChange={(event) => onNodeChange(event.target.value)}
          />
          <Button type="submit" disabled={isRunning} className="connection-submit w-full sm:min-w-52 sm:w-auto">
            <PixelIcon name="antenna" className="size-4 shrink-0" />
            {isRunning ? "Handshaking..." : "Run Handshake"}
          </Button>
        </div>
        <p id="connection-node-hint" className="text-xs leading-5 text-muted-foreground">Host and port, such as seed.bitnodes.io:8333. Use [address]:port for IPv6.</p>
      </form>

      {error ? <p role="alert" className="connection-notice text-sm leading-6 text-destructive">Handshake failed: {error}</p> : null}

      <section aria-labelledby="connection-summary-title" className="observatory-section space-y-5" aria-busy={isRunning}>
        <h2 id="connection-summary-title" className="connection-section-title">Peer summary</h2>
        {isRunning ? (
          <div className="space-y-3">
            <div role="progressbar" aria-label="Handshake in progress" className="connection-handshake flex max-w-md items-center gap-4">
              <PixelIcon name="terminal" className="size-6 shrink-0 text-platinum" />
              <div className="connection-handshake-lane" aria-hidden="true">
                <span className="connection-handshake-packet" />
              </div>
              <PixelIcon name="antenna" className="size-6 shrink-0 text-platinum" />
            </div>
            <p className="text-sm leading-6 text-muted-foreground">Waiting for the peer response.</p>
          </div>
        ) : lastHandshake ? (
          <DataList
            className="connection-summary"
            items={[
              { label: "Node", value: lastHandshake.node },
              { label: "Protocol version", value: lastHandshake.protocolVersion },
              { label: "Services", value: lastHandshake.serviceNames.join(", ") || "None reported" },
              { label: "Service flags", value: lastHandshake.services },
              { label: "User agent", value: lastHandshake.userAgent },
              { label: "Start height", value: lastHandshake.startHeight },
            ]}
          />
        ) : (
          <p className="text-sm leading-6 text-muted-foreground">
            {error ? "No peer summary was received. Check the address and session log, then try again." : "No handshake result yet. Run a handshake to inspect the peer."}
          </p>
        )}
      </section>
    </section>
  );
}
