import { useEffect, useRef, useState } from "react";

import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { PixelIcon } from "@/components/ui/pixel-icon";
import { getAgentsGuideMarkdown, getAgentsGuideUrl } from "@/lib/api/docs-http";

import "./agent-guide-page.css";

export function AgentGuidePage() {
  const [markdown, setMarkdown] = useState("");
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState<string | null>(null);
  const copyTimeout = useRef<number | undefined>(undefined);
  const guideUrl = getAgentsGuideUrl();

  useEffect(() => {
    void refreshGuide();
    return () => window.clearTimeout(copyTimeout.current);
  }, []);

  async function refreshGuide() {
    setIsLoading(true);
    setError(null);
    setCopied(false);
    setCopyError(null);
    window.clearTimeout(copyTimeout.current);

    try {
      setMarkdown(await getAgentsGuideMarkdown());
    } catch (nextError) {
      setMarkdown("");
      setError(nextError instanceof Error ? nextError.message : String(nextError));
    } finally {
      setIsLoading(false);
    }
  }

  async function copyMarkdown() {
    setCopyError(null);
    try {
      await navigator.clipboard.writeText(markdown);
      setCopied(true);
      window.clearTimeout(copyTimeout.current);
      copyTimeout.current = window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopyError("Could not copy Markdown. Open Raw to copy the source manually.");
    }
  }

  return (
    <section className="observatory-theme agent-guide-page min-w-0 space-y-6" data-page="agent-guide" aria-labelledby="agent-guide-title">
        <header className="flex flex-col gap-5 lg:flex-row lg:items-start lg:justify-between">
          <div className="min-w-0 max-w-2xl space-y-3">
            <Badge variant="muted">Markdown source</Badge>
            <h1 id="agent-guide-title" className="agent-guide-title">Agent Guide</h1>
            <p className="text-sm leading-6 text-muted-foreground">
              API workflows, caching rules and when to consult OpenAPI. Copy the complete Markdown or open the raw source.
            </p>
          </div>
          <div className="agent-guide-actions flex shrink-0 flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label="Refresh agent guide"
              title="Refresh agent guide"
              onClick={() => void refreshGuide()}
              disabled={isLoading}
            >
              <PixelIcon name="refresh" className="size-5 text-platinum" />
            </Button>
            <Button
              type="button"
              variant="default"
              size="sm"
              className="min-w-40"
              onClick={() => void copyMarkdown()}
              disabled={isLoading || !markdown}
            >
              <PixelIcon name={copied ? "check" : "clipboard"} className="size-4 shrink-0" />
              {copied ? "Copied" : "Copy markdown"}
            </Button>
            <a
              href={guideUrl}
              className={buttonVariants({ variant: "ghost", size: "sm" })}
              data-slot="button"
              data-variant="ghost"
              data-size="sm"
            >
              <PixelIcon name="externalLink" className="size-4 shrink-0" />
              Raw
            </a>
          </div>
        </header>
        <p role="status" className="sr-only">{copied ? "Markdown copied." : ""}</p>
        {copyError ? <p role="alert" className="agent-guide-notice text-sm leading-6 text-destructive">{copyError}</p> : null}

        {isLoading ? (
          <p role="status" className="agent-guide-notice text-sm text-muted-foreground">Loading agent guide markdown.</p>
        ) : error ? (
          <div role="alert" className="agent-guide-notice space-y-2 text-sm leading-6 text-destructive">
            <p className="font-display text-[10px] leading-5">
              Guide unavailable
            </p>
            <p>
              Could not load agents.md: {error}
            </p>
          </div>
        ) : markdown ? (
          <pre role="region" aria-label="Agent guide Markdown" tabIndex={0} className="agent-guide-source panel-scrollbar max-h-[calc(100svh-15rem)] overflow-auto border-t border-border pt-6 font-mono text-xs leading-6 text-platinum">
            <code>{markdown}</code>
          </pre>
        ) : <p role="status" className="agent-guide-notice text-sm text-muted-foreground">No guide content available.</p>}
    </section>
  );
}
