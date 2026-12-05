import { Badge } from "@/components/ui/badge";

export type DataKind = "observed" | "demo" | "simulation";

const labels: Record<DataKind, string> = {
  observed: "Crawler observations",
  demo: "Demo replay",
  simulation: "Educational simulation",
};

/** Keep the source visible beside a visualization, including in demo builds. */
export function DataProvenance({ kind }: { kind: DataKind }) {
  return <Badge variant="muted">{labels[kind]}</Badge>;
}
