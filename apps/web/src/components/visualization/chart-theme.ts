/** Shared by Recharts, SVG charts, and future renderers through CSS variables. */
export const chartTheme = {
  series: [
    "var(--color-chart-1)",
    "var(--color-chart-2)",
    "var(--color-chart-3)",
    "var(--color-chart-4)",
    "var(--color-chart-5)",
  ],
  primary: "var(--color-chart-1)",
  muted: "var(--color-chart-muted)",
  grid: "var(--color-chart-grid)",
  surface: "var(--color-background)",
  highlight: "var(--color-primary-strong)",
} as const;
