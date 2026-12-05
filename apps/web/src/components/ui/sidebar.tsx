import { ChevronLeft, ChevronRight, ChevronUp, Settings2 } from "lucide-react";
import { type ButtonHTMLAttributes, type HTMLAttributes, type ReactNode, useEffect, useId, useState } from "react";
import { createPortal } from "react-dom";

import { cn } from "@/lib/utils";

export function Sidebar({ className, ...props }: HTMLAttributes<HTMLElement>) {
  return (
    <aside
      className={cn(
        "relative z-20 flex h-full flex-col overflow-hidden border-r border-border bg-background",
        className,
      )}
      {...props}
    />
  );
}

export function SidebarTrigger({
  collapsed = false,
  className,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { collapsed?: boolean }) {
  const Icon = collapsed ? ChevronRight : ChevronLeft;

  return (
    <button
      type="button"
      aria-expanded={!collapsed}
      className={cn(
        "inline-flex size-11 cursor-pointer items-center justify-center rounded-lg text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring outline-none",
        className,
      )}
      {...props}
    >
      <Icon className="h-4 w-4" />
      <span className="sr-only">{collapsed ? "Expand sidebar" : "Collapse sidebar"}</span>
    </button>
  );
}

export function SidebarHeader({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn("border-b border-border px-3 py-3", className)}
      {...props}
    />
  );
}

export function SidebarContent({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("panel-scrollbar sidebar-scrollbar min-h-0 flex-1 overflow-y-auto overflow-x-visible px-2 py-3", className)} {...props} />;
}

export function SidebarGroup({
  className,
  label,
  children,
  ...props
}: HTMLAttributes<HTMLDivElement> & { label?: string; children: ReactNode }) {
  return (
    <section className={cn("space-y-2", className)} {...props}>
      {label ? (
        <p className="px-2 font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-muted-foreground">
          {label}
        </p>
      ) : null}
      {children}
    </section>
  );
}

export function SidebarFooter({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn("shrink-0 border-t border-border px-3 py-3", className)}
      {...props}
    />
  );
}

export function SidebarProfile({
  collapsed = false,
  name,
  role,
  ...props
}: HTMLAttributes<HTMLDivElement> & {
  collapsed?: boolean;
  name: string;
  role: string;
}) {
  return (
    <div
      className={cn(
        "flex items-center rounded-lg border border-border/80 bg-background/40",
        collapsed ? "justify-center px-0 py-3" : "justify-between px-3 py-3",
      )}
      {...props}
    >
      <div className={cn("flex items-center", collapsed ? "justify-center" : "gap-3")}>
        <div className="flex h-8 w-8 items-center justify-center rounded-md border border-border bg-muted/60 font-mono text-xs font-semibold uppercase tracking-[0.08em] text-foreground">
          OP
        </div>
        {collapsed ? null : (
          <div className="min-w-0">
            <p className="truncate font-mono text-xs font-semibold uppercase tracking-[0.08em] text-foreground">
              {name}
            </p>
            <p className="truncate text-xs text-muted-foreground">{role}</p>
          </div>
        )}
      </div>
      {collapsed ? null : (
        <div className="flex items-center gap-1 text-muted-foreground">
          <button
            type="button"
            className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-transparent hover:bg-muted hover:text-foreground"
            title="Settings"
          >
            <Settings2 className="h-4 w-4" />
          </button>
          <button
            type="button"
            className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-transparent hover:bg-muted hover:text-foreground"
            title="Open profile"
          >
            <ChevronUp className="h-4 w-4" />
          </button>
        </div>
      )}
    </div>
  );
}

type SidebarNavButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  active?: boolean;
  collapsed?: boolean;
  icon?: ReactNode;
  title: string;
  description?: string;
  tooltip?: string;
};

export function SidebarNavButton({
  active = false,
  collapsed = false,
  className,
  icon,
  title,
  tooltip,
  onPointerEnter,
  onPointerLeave,
  onFocus,
  onBlur,
  onKeyDown,
  ...props
}: SidebarNavButtonProps) {
  const tooltipId = useId();
  const [tooltipPosition, setTooltipPosition] = useState<{ left: number; top: number } | null>(null);

  function showTooltip(button: HTMLButtonElement) {
    if (!collapsed) return;
    const rect = button.getBoundingClientRect();
    setTooltipPosition({ left: rect.right + 10, top: rect.top + rect.height / 2 });
  }

  useEffect(() => {
    if (!tooltipPosition) return;
    const dismiss = () => setTooltipPosition(null);
    window.addEventListener("scroll", dismiss, true);
    window.addEventListener("resize", dismiss);
    return () => {
      window.removeEventListener("scroll", dismiss, true);
      window.removeEventListener("resize", dismiss);
    };
  }, [tooltipPosition]);

  return (
    <button
      type="button"
      className={cn(
        "group relative flex min-h-11 w-full cursor-pointer rounded-lg px-3 py-2.5 text-left transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset",
        collapsed ? "items-center justify-center" : "items-center gap-3",
        active
          ? "bg-primary/8 text-primary"
          : "bg-transparent text-muted-foreground hover:bg-muted hover:text-foreground",
        className,
      )}
      aria-label={collapsed ? title : undefined}
      aria-current={active ? "page" : undefined}
      aria-describedby={collapsed && tooltipPosition ? tooltipId : undefined}
      {...props}
      onPointerEnter={(event) => {
        onPointerEnter?.(event);
        showTooltip(event.currentTarget);
      }}
      onPointerLeave={(event) => {
        onPointerLeave?.(event);
        setTooltipPosition(null);
      }}
      onFocus={(event) => {
        onFocus?.(event);
        showTooltip(event.currentTarget);
      }}
      onBlur={(event) => {
        onBlur?.(event);
        setTooltipPosition(null);
      }}
      onKeyDown={(event) => {
        onKeyDown?.(event);
        if (event.key === "Escape") setTooltipPosition(null);
      }}
    >
      {active ? <span aria-hidden="true" className="absolute left-0 top-1/2 h-4 w-0.5 -translate-y-1/2 rounded-full bg-primary" /> : null}
      <span
        aria-hidden="true"
        className="flex size-5 shrink-0 items-center justify-center"
      >
        {icon}
      </span>
      {collapsed ? null : (
        <span className="min-w-0">
          <span className="block font-mono text-sm font-medium tracking-[0.02em] text-inherit">
            {title}
          </span>
        </span>
      )}
      {collapsed && tooltipPosition ? createPortal(
        <span
          id={tooltipId}
          role="tooltip"
          className="pointer-events-none fixed z-50 max-w-xs -translate-y-1/2 rounded-lg border border-border bg-popover px-3 py-2 font-mono text-xs text-foreground shadow-md"
          style={tooltipPosition}
        >
          {tooltip ?? title}
        </span>,
        document.body,
      ) : null}
    </button>
  );
}
