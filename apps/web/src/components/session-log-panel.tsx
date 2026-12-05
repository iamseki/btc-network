import { ChevronDown, ChevronUp, Terminal, Trash2 } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { PixelIcon } from "@/components/ui/pixel-icon";
import { cn } from "@/lib/utils";
import type { UiLogEvent } from "@/lib/api/types";

import "./session-log-panel.css";

type SessionLogPanelProps = {
  observatory?: boolean;
  events: UiLogEvent[];
  isOpen: boolean;
  onToggle: () => void;
  onClear: () => void;
};

const levelTone = {
  info: "default",
  warn: "muted",
  error: "muted",
} as const;

export function SessionLogPanel({
  observatory = false,
  events,
  isOpen,
  onToggle,
  onClear,
}: SessionLogPanelProps) {
  const latestEvent = events[0] ?? null;
  const disclosureIcon = observatory ? (
    <PixelIcon name="chevronRight" className={cn("size-4 shrink-0", isOpen ? "rotate-90" : "-rotate-90")} />
  ) : isOpen ? <ChevronDown className="h-4 w-4 text-muted-foreground" /> : <ChevronUp className="h-4 w-4 text-muted-foreground" />;

  return (
    <section data-slot="session-log" className={cn("border-t border-border bg-card/92 shadow-[0_-10px_30px_rgba(0,0,0,0.25)]", observatory && "observatory-theme")}>
      <div className="px-3 py-3 md:px-4 lg:px-6">
        <div className="flex items-center gap-3">
          <button
            data-slot="session-log-trigger"
            type="button"
            className="flex min-w-0 w-full cursor-pointer items-start gap-3 rounded-[6px] border border-border/80 bg-background/70 px-3 py-2 text-left transition-colors hover:border-primary/40 hover:bg-muted/40 sm:items-center"
            aria-expanded={isOpen}
            aria-controls="session-log-panel"
            onClick={onToggle}
          >
            <div data-slot="session-log-icon" className="mt-0.5 rounded-md border border-primary/30 bg-primary/10 p-2 text-primary sm:mt-0">
              {observatory ? <PixelIcon name="terminal" className="size-6" /> : <Terminal className="h-4 w-4" />}
            </div>
            <div className="min-w-0 flex-1">
              <p data-slot="session-log-label" className="font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-muted-foreground">
                Session Log
              </p>
              <p className="truncate text-sm text-foreground">
                {latestEvent ? latestEvent.message : "No events captured for this session yet."}
              </p>
            </div>
            <div className="hidden shrink-0 items-center gap-2 sm:flex">
              <Badge variant="muted">{events.length} events</Badge>
              {latestEvent ? (
                <Badge
                  variant={levelTone[latestEvent.level]}
                  className={cn(
                    latestEvent.level === "error" && "border-red-500/40 text-red-300",
                    latestEvent.level === "warn" && "border-amber-500/40 text-amber-300",
                  )}
                >
                  {latestEvent.level}
                </Badge>
              ) : null}
            </div>
            {latestEvent ? (
              <Badge
                variant={levelTone[latestEvent.level]}
                className={cn(
                  "shrink-0 self-center sm:hidden",
                  latestEvent.level === "error" && "border-red-500/40 text-red-300",
                  latestEvent.level === "warn" && "border-amber-500/40 text-amber-300",
                )}
              >
                {latestEvent.level}
              </Badge>
            ) : null}
            {observatory ? <span className="hidden sm:contents">{disclosureIcon}</span> : disclosureIcon}
          </button>

          <div className="flex shrink-0 items-center justify-end gap-2">
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={onClear}
              disabled={events.length === 0}
              aria-label="Clear session log"
            >
              {observatory ? <PixelIcon name="trash" className="size-4 shrink-0" /> : <Trash2 className="h-4 w-4" />}
              <span className="hidden sm:inline">Clear</span>
            </Button>
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={onToggle}
              aria-label={isOpen ? "Collapse session log" : "Expand session log"}
              aria-expanded={isOpen}
              aria-controls="session-log-panel"
            >
              {observatory ? disclosureIcon : isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronUp className="h-4 w-4" />}
              <span className="hidden sm:inline">{isOpen ? "Collapse" : "Expand"}</span>
            </Button>
          </div>
        </div>

        {isOpen ? (
          <div
            id="session-log-panel"
            role="region"
            aria-label="Session events"
            tabIndex={0}
            className="panel-scrollbar mt-3 max-h-[50vh] overflow-y-auto rounded-[8px] border border-border/80 bg-background/85 p-3 md:max-h-[22rem]"
          >
            <ul className="grid gap-3">
              {events.map((event) => (
                <li
                  data-slot="session-log-event"
                  key={`${event.at}-${event.message}`}
                  className="rounded-[6px] border border-border/70 bg-muted/30 px-4 py-3 text-sm"
                >
                  <div className="mb-1 flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
                    <Badge
                      variant={levelTone[event.level]}
                      className={cn(
                        "w-fit",
                        event.level === "error" && "border-red-500/40 text-red-300",
                        event.level === "warn" && "border-amber-500/40 text-amber-300",
                      )}
                    >
                      {event.level}
                    </Badge>
                    <span className="break-all font-mono text-[11px] text-muted-foreground">
                      {event.at}
                    </span>
                  </div>
                  <p className="break-words text-foreground">{event.message}</p>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
    </section>
  );
}
