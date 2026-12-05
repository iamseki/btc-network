import { CircleHelp } from "lucide-react";
import { memo, useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  Pie,
  PieChart,
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar,
  RadarChart,
  ResponsiveContainer,
  XAxis,
  YAxis,
} from "recharts";
import { Badge } from "@/components/ui/badge";
import { ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { chartTheme } from "@/components/visualization/chart-theme";
import { ChartDataTable, type ChartDataRow } from "@/components/visualization/chart-data-table";
import type {
  LastRunAsnCountItem,
  LastRunCountryCountItem,
  LastRunNetworkTypeCountItem,
  LastRunStartHeightCountItem,
} from "@/lib/api/types";

type LastRunDashboardProps = {
  asns: LastRunAsnCountItem[];
  countries: LastRunCountryCountItem[];
  runId: string | null;
};

type LastRunSidebarChartsProps = {
  networkTypes: LastRunNetworkTypeCountItem[];
  startHeights: LastRunStartHeightCountItem[];
};

const PIE_COLORS = chartTheme.series;
const BAR_COLOR = chartTheme.primary;
const BAR_MUTED_COLOR = chartTheme.muted;

export const LastRunSidebarCharts = memo(function LastRunSidebarCharts({
  networkTypes,
  startHeights,
}: LastRunSidebarChartsProps) {
  const consensusHeights = startHeights.slice(0, 5);
  const compact = useCompactCharts();

  return (
    <div className="space-y-4 sm:space-y-6">
      <AnalyticsCard
        title="Network Type Distribution"
        subtitle="Latest run transport mix"
        tooltip="Shows which transport families verified nodes used in the latest crawl snapshot. Larger slices mean a bigger share of reachable peers on that transport."
        badge={`${networkTypes.length} buckets`}
        rows={networkTypes.map((row, index) => ({ label: row.networkType, value: row.nodeCount, color: PIE_COLORS[index % PIE_COLORS.length] }))}
      >
        {networkTypes.length === 0 ? (
          <DashboardEmpty message="No verified network-type buckets were returned for the latest run." />
        ) : (
          <NetworkTypePieChart compact={compact} rows={networkTypes} />
        )}
      </AnalyticsCard>

      <AnalyticsCard
        title="Height Consensus"
        subtitle="Top 5 advertised start heights"
        tooltip="Shows how tightly verified peers cluster around one announced chain height. A dominant ring suggests strong height agreement; a spread suggests lag or mixed views."
        badge={`${consensusHeights.length} heights`}
        rows={consensusHeights.map((row) => ({ label: formatHeightLabel(row.startHeight), value: row.nodeCount }))}
      >
        {consensusHeights.length === 0 ? (
          <DashboardEmpty message="No start-height buckets were returned for the latest run." />
        ) : (
          <StartHeightRadarChart compact={compact} rows={consensusHeights} />
        )}
      </AnalyticsCard>
    </div>
  );
});

export const LastRunDashboard = memo(function LastRunDashboard({
  asns,
  countries,
  runId,
}: LastRunDashboardProps) {
  const topAsns = asns.slice(0, 10);
  const topCountries = countries.slice(0, 10);
  const compact = useCompactCharts();

  return (
    <section className="space-y-4 sm:space-y-6">
      <div className="grid gap-4 sm:gap-6 xl:grid-cols-[minmax(0,0.95fr)_minmax(0,1.05fr)]">
        <AnalyticsCard
          title="Top ASN Distribution"
          subtitle="Verified nodes by network operator"
          tooltip="Highlights which networks host the most verified peers in the latest crawl snapshot. Higher bars mean more concentration inside one operator footprint."
          badge={runId ?? "Latest run"}
          rows={topAsns.map((row) => ({ label: row.asnOrganization ?? `AS${row.asn}`, value: row.nodeCount }))}
        >
          {topAsns.length === 0 ? (
            <DashboardEmpty message="No ASN buckets were returned for the latest run." />
          ) : (
            <AsnHorizontalBarChart compact={compact} rows={topAsns} />
          )}
        </AnalyticsCard>

        <AnalyticsCard
          title="Top Country Distribution"
          subtitle="Verified nodes by country code"
          tooltip="Shows where the latest crawl snapshot found verified nodes. Hover or tap a bar to compare top countries and read exact counts quickly."
          badge={`${topCountries.length} countries`}
          rows={topCountries.map((row) => ({ label: row.country, value: row.nodeCount }))}
        >
          {topCountries.length === 0 ? (
            <DashboardEmpty message="No country buckets were returned for the latest run." />
          ) : (
            <CountryInteractiveBarChart compact={compact} rows={topCountries} />
          )}
        </AnalyticsCard>
      </div>
    </section>
  );
});

function NetworkTypePieChart({
  compact,
  rows,
}: {
  compact: boolean;
  rows: LastRunNetworkTypeCountItem[];
}) {
  const chartRows = rows.map((row, index) => ({
    ...row,
    fill: PIE_COLORS[index % PIE_COLORS.length],
  }));

  return (
    <ChartContainer
      aria-label="Verified nodes by transport family"
      config={Object.fromEntries(
        chartRows.map((row) => [
          row.networkType,
          {
            label: row.networkType,
            color: row.fill,
          },
        ]),
      )}
      className={compact ? "h-[230px]" : "h-[290px]"}
    >
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <ChartTooltip
            content={
              <ChartTooltipContent
                formatter={(value, _name, entry) => [
                  String(entry.payload?.networkType ?? ""),
                  formatCount(value),
                ]}
              />
            }
          />
          <Pie
            data={chartRows}
            dataKey="nodeCount"
            nameKey="networkType"
            innerRadius={compact ? 34 : 42}
            outerRadius={compact ? 74 : 96}
            paddingAngle={3}
            stroke={chartTheme.surface}
            strokeWidth={2}
            isAnimationActive={false}
          >
            {chartRows.map((row) => (
              <Cell key={row.networkType} fill={row.fill} />
            ))}
          </Pie>
        </PieChart>
      </ResponsiveContainer>
    </ChartContainer>
  );
}

function AsnHorizontalBarChart({
  compact,
  rows,
}: {
  compact: boolean;
  rows: LastRunAsnCountItem[];
}) {
  const chartRows = [...rows]
    .reverse()
    .map((row) => ({
      ...row,
      label: row.asnOrganization ?? `AS${row.asn}`,
    }));

  return (
    <ChartContainer
      aria-label="Verified nodes by network operator"
      config={{
        nodeCount: {
          label: "Nodes",
          color: BAR_COLOR,
        },
      }}
      className={compact ? "h-[280px]" : "h-[320px]"}
    >
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={chartRows} layout="vertical" margin={{ left: compact ? 0 : 12, right: compact ? 4 : 18 }}>
          <CartesianGrid horizontal={false} stroke={chartTheme.grid} />
          <XAxis type="number" hide />
          <YAxis
            type="category"
            dataKey="label"
            width={compact ? 86 : 132}
            tickLine={false}
            axisLine={false}
            tick={{ fill: "var(--color-muted-foreground)", fontSize: 12 }}
            tickFormatter={(value) => truncateLabel(String(value), compact ? 12 : 20)}
          />
          <ChartTooltip
            cursor={false}
            content={
              <ChartTooltipContent
                formatter={(value, _name, entry) => [
                  String(entry.payload?.label ?? ""),
                  formatCount(value),
                ]}
              />
            }
          />
          <Bar dataKey="nodeCount" radius={0} fill={BAR_COLOR} isAnimationActive={false}>
            {compact ? null : (
              <LabelList
                dataKey="nodeCount"
                position="right"
                offset={10}
                className="fill-foreground font-mono text-[11px]"
                formatter={(value: unknown) => formatCount(value)}
              />
            )}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </ChartContainer>
  );
}

function CountryInteractiveBarChart({
  compact,
  rows,
}: {
  compact: boolean;
  rows: LastRunCountryCountItem[];
}) {
  const [activeIndex, setActiveIndex] = useState(0);
  const activeCountry = rows[activeIndex] ?? null;

  return (
    <div className="space-y-4">
      <div className="rounded-[10px] border border-border/70 bg-background/55 px-3 py-3">
        <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
          Focus Country
        </p>
        <div className="mt-2 flex items-end justify-between gap-3">
          <div>
            <p className="font-serif text-[1.55rem] text-foreground sm:text-[1.8rem]">
              {activeCountry?.country ?? "n/a"}
            </p>
            <p className="text-sm text-muted-foreground">
              {activeCountry ? `${formatCount(activeCountry.nodeCount)} verified nodes` : "No active country"}
            </p>
          </div>
          <Badge variant="muted">{activeIndex + 1} / {rows.length}</Badge>
        </div>
      </div>

      <ChartContainer
        aria-label="Verified nodes by country"
        config={{
          nodeCount: {
            label: "Nodes",
            color: BAR_COLOR,
          },
        }}
        className={compact ? "h-[240px]" : "h-[280px]"}
      >
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={rows} margin={{ top: 18, left: compact ? 0 : 12, right: compact ? 0 : 18 }} onMouseMove={(state) => {
            if (typeof state?.activeTooltipIndex === "number") {
              setActiveIndex(state.activeTooltipIndex);
            }
          }}>
            <CartesianGrid vertical={false} stroke={chartTheme.grid} />
            <XAxis dataKey="country" tickLine={false} axisLine={false} tick={{ fill: "var(--color-muted-foreground)", fontSize: 12 }} />
            <YAxis hide />
            <ChartTooltip
              cursor={{ fill: chartTheme.grid }}
              content={
                <ChartTooltipContent
                  formatter={(value, _name, entry) => [
                    String(entry.payload?.country ?? ""),
                    formatCount(value),
                  ]}
                />
              }
            />
            <Bar dataKey="nodeCount" radius={0} isAnimationActive={false}>
              {compact ? null : (
                <LabelList
                  dataKey="nodeCount"
                  position="top"
                  className="fill-foreground font-mono text-[11px]"
                  formatter={(value: unknown) => formatCount(value)}
                />
              )}
              {rows.map((row, index) => (
                <Cell
                  key={row.country}
                  fill={index === activeIndex ? BAR_COLOR : BAR_MUTED_COLOR}
                />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </ChartContainer>
    </div>
  );
}

function StartHeightRadarChart({
  compact,
  rows,
}: {
  compact: boolean;
  rows: LastRunStartHeightCountItem[];
}) {
  const chartRows = rows.map((row) => ({
    heightLabel: formatHeightLabel(row.startHeight),
    nodeCount: row.nodeCount,
  }));

  return (
    <ChartContainer
      aria-label="Verified nodes by advertised start height"
      config={{
        nodeCount: {
          label: "Nodes",
          color: BAR_COLOR,
        },
      }}
      className={compact ? "h-[240px]" : "h-[300px]"}
    >
      <ResponsiveContainer width="100%" height="100%">
        <RadarChart data={chartRows} outerRadius="58%">
          <ChartTooltip
            content={
              <ChartTooltipContent
                formatter={(value, _name, entry) => [
                  String(entry.payload?.heightLabel ?? ""),
                  `${formatCount(value)} nodes`,
                ]}
              />
            }
          />
          <PolarGrid gridType="polygon" stroke={chartTheme.grid} />
          <PolarAngleAxis dataKey="heightLabel" tickLine={false} tick={{ fill: "var(--color-muted-foreground)", fontSize: 11 }} />
          <PolarRadiusAxis axisLine={false} tick={false} tickLine={false} />
          <Radar
            dataKey="nodeCount"
            stroke={BAR_COLOR}
            fill={BAR_COLOR}
            fillOpacity={0.24}
            strokeWidth={2}
            isAnimationActive={false}
            dot={{
              r: 4,
              fill: chartTheme.highlight,
              stroke: chartTheme.surface,
              strokeWidth: 1.5,
            }}
          />
        </RadarChart>
      </ResponsiveContainer>
    </ChartContainer>
  );
}

function AnalyticsCard({
  title,
  subtitle,
  tooltip,
  badge,
  rows,
  children,
}: {
  title: string;
  subtitle: string;
  tooltip: string;
  badge: string;
  rows: ChartDataRow[];
  children: React.ReactNode;
}) {
  return (
    <div className="instrument-panel sm:p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-primary">
              {title}
            </p>
            <InfoTooltip label={title} tooltip={tooltip} />
          </div>
          <p className="mt-1 text-sm text-muted-foreground">{subtitle}</p>
        </div>
        <Badge className="max-w-full truncate text-[10px] tracking-[0.14em] sm:text-[11px] sm:tracking-[0.2em]" variant="muted">
          {badge}
        </Badge>
      </div>
      <div className="mt-4">{children}</div>
      {rows.length > 0 ? <ChartDataTable title={title} rows={rows} /> : null}
    </div>
  );
}

function InfoTooltip({ label, tooltip }: { label: string; tooltip: string }) {
  return (
    <span className="group/tooltip relative mt-0.5 inline-flex">
      <button
        type="button"
        aria-label={`${label} explanation`}
        className="inline-flex h-4 w-4 items-center justify-center rounded-full text-muted-foreground/80 transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <CircleHelp className="h-3.5 w-3.5" />
      </button>
      <span
        role="tooltip"
        className="visualization-tooltip pointer-events-none absolute right-0 top-[calc(100%+0.45rem)] z-10 w-56 px-2.5 py-2 text-xs leading-5 opacity-0 group-hover/tooltip:opacity-100 group-focus-within/tooltip:opacity-100"
      >
        {tooltip}
      </span>
    </span>
  );
}

function DashboardEmpty({ message }: { message: string }) {
  return (
    <div className="instrument-panel px-4 py-6 text-sm text-muted-foreground">
      {message}
    </div>
  );
}

function useCompactCharts() {
  const [compact, setCompact] = useState(false);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return;
    }

    const query = window.matchMedia("(max-width: 640px)");
    const sync = () => setCompact(query.matches);

    sync();
    query.addEventListener("change", sync);

    return () => query.removeEventListener("change", sync);
  }, []);

  return compact;
}

function formatCount(value: unknown): string {
  if (typeof value !== "number") {
    return String(value ?? "");
  }

  return value.toLocaleString();
}

function truncateLabel(value: string, maxLength: number): string {
  if (value.length <= maxLength) {
    return value;
  }

  return `${value.slice(0, maxLength - 1)}…`;
}

function formatHeightLabel(value: number): string {
  return value.toLocaleString();
}
