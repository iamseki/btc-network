import type { SVGProps } from "react";

const paths = {
  chart: "M2 10h4v8H2zM8 6h4v12H8zM14 2h4v16h-4z",
  shield: "M4 2h12v2h2v6h-2v4h-2v2h-2v2H8v-2H6v-2H4v-4H2V4h2zM6 4v2H4v4h2v4h2v2h4v-2h2v-4h2V6h-2V4zM9 6h2v5H9zM9 12h2v2H9z",
  terminal: "M2 4h2v2h2v2h2v2H6v2H4v2H2v-2h2v-2h2V8H4V6H2zM10 14h8v2h-8z",
  antenna: "M4 2h2v2H4v2H2v8h2v2h2v2H4v-2H2v-2H0V6h2V4h2zM14 2h2v2h2v2h2v8h-2v2h-2v2h-2v-2h2v-2h2V6h-2V4h-2zM8 8h4v4H8zM9 12h2v6H9z",
  peers: "M8 0h4v4H8zM9 4h2v4H9zM4 8h12v2H4zM3 10h2v4H3zM15 10h2v4h-2zM1 14h6v6H1zM13 14h6v6h-6z",
  height: "M8 0h4v2h2v2h2v2h-4v6H8V6H4V4h2V2h2zM2 14h16v4H2z",
  blocks: "M2 2h6v6H2zM12 2h6v6h-6zM2 12h6v6H2zM12 12h6v6h-6z",
  coffee: "M2 4h12v2h4v2h2v6h-2v2h-4v2H4v-2H2zM14 8v6h2V8zM2 18h14v2H2zM4 0h2v2H4zM8 0h2v2H8z",
  chevronLeft: "M10 2h4v2h-2v2h-2v2H8v4h2v2h2v2h2v2h-4v-2H8v-2H6v-2H4V8h2V6h2V4h2z",
  chevronRight: "M6 2h4v2h2v2h2v2h2v4h-2v2h-2v2h-2v2H6v-2h2v-2h2v-2h2V8h-2V6H8V4H6z",
} as const;

export type PixelIconName = keyof typeof paths;

/** Integer-grid silhouettes stay sharp at the sidebar's native 20px size. */
export function PixelIcon({ name, ...props }: SVGProps<SVGSVGElement> & { name: PixelIconName }) {
  return (
    <svg
      viewBox="0 0 20 20"
      width={20}
      height={20}
      fill="currentColor"
      shapeRendering="crispEdges"
      aria-hidden="true"
      focusable="false"
      data-slot="pixel-icon"
      {...props}
    >
      <path d={paths[name]} fillRule="evenodd" />
    </svg>
  );
}
