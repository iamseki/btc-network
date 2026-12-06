import type { SVGProps } from "react";

type Glyph = { base: string; shadow: string; highlight: string; detail?: string };

const glyphs = {
  close: {
    base: "M3 2h3v3h3v3h3V5h3V2h3v3h3v3h-3v3h-3v3h3v3h3v3h-3v3h-3v-3h-3v-3H9v3H6v3H3v-3H0v-3h3v-3h3v-3H3V8H0V5h3z",
    shadow: "M15 2h3v3h3v3h-3v3h-3v3h3v3h3v3h-3v3h-3v-3h-3v-3h3v-3h-3v-3h3V8h3V5h-3z",
    highlight: "M3 2h3v1H3zM15 2h3v1h-3zM6 5h3v1H6zM3 17h3v1H3z",
  },
  download: {
    base: "M10 1h4v10h4v3h-3v3h-2v2h-2v-2H9v-3H6v-3h4zM2 17h3v4h14v-4h3v6H2z",
    shadow: "M12 3h2v8h4v3h-3v3h-2v2h-1zM19 17h3v6H2v-2h17z",
    highlight: "M10 1h4v1h-4zM6 11h4v1H6zM2 17h3v1H2zM5 21h14v1H5z",
  },
  trash: {
    base: "M8 1h8v3h6v3H2V4h6zM4 9h16v12h-2v2H6v-2H4zM7 11v8h3v-8zM14 11v8h3v-8z",
    shadow: "M18 9h2v12h-2v2H6v-2h12zM2 6h20v1H2z",
    highlight: "M8 1h8v1H8zM2 4h20v1H2zM4 9h2v11H4z",
  },
  clipboard: {
    base: "M8 1h8v2h4v2h2v16h-2v2H4v-2H2V5h2V3h4zM5 6v14h14V6h-3v2H8V6zM10 3v3h4V3z",
    shadow: "M19 6h3v15h-2v2H4v-2h15zM8 6h8v2H8z",
    highlight: "M8 1h8v1H8zM4 3h4v1H4zM2 5h1v15H2z",
  },
  externalLink: {
    base: "M13 1h10v10h-3V6l-9 9-2-2 9-9h-5zM3 5h7v3H5v11h11v-5h3v7h-2v1H3v-2H2V7h1z",
    shadow: "M20 4h3v7h-3zM16 19h3v2h-2v1H3v-2h13z",
    highlight: "M13 1h10v1H13zM3 5h7v1H3zM2 8h1v10H2z",
  },
  check: {
    base: "M2 11h3v3h3v3h3v-3h3v-3h3V8h3V5h3v6h-3v3h-3v3h-3v3H8v-3H5v-3H2z",
    shadow: "M8 17h3v3H8zM14 14h3v3h-3zM20 8h3v3h-3z",
    highlight: "M2 11h3v1H2zM17 8h3v1h-3zM20 5h3v1h-3z",
  },
  chevronsUpDown: {
    base: "M11 2h2v2h2v2h2v2h2v2h-4V8h-2V6h-2v2H9v2H5V8h2V6h2V4h2zM5 14h4v2h2v2h2v-2h2v-2h4v2h-2v2h-2v2h-2v2h-2v-2H9v-2H7v-2H5z",
    shadow: "M13 4h2v2h2v2h2v2h-2V8h-2V6h-2zM13 18h2v2h-2v2h-2v-2h2z",
    highlight: "M11 2h2v1h-2zM5 14h4v1H5zM15 14h4v1h-4z",
  },
  refresh: {
    base: "M7 3h9v2h3V2h3v9h-9V8h4V6h-2V5H8v2H6v3H3V7h2V5h2zM2 13h9v3H7v2h2v1h7v-2h2v-3h3v3h-2v2h-2v2H8v-2H5v3H2z",
    shadow: "M19 2h3v9h-9v-1h6zM18 14h3v3h-2v2h-2v2H8v-1h8v-2h2z",
    highlight: "M7 3h9v1H7zM3 7h1v3H3zM2 13h9v1H2zM9 19h7v1H9z",
  },
  search: {
    base: "M6 2h8v2h3v3h2v8h-2v2h-2v2H7v-2H4v-3H2V7h2V4h2zM16 16h3v2h2v2h2v3h-3v-2h-2v-2h-2z",
    shadow: "M7 5h7v2h2v7h-2v2H7v-2H5V7h2zM18 18h3v2h2v3h-3v-2h-2z",
    highlight: "M6 2h8v1H6zM2 7h1v7H2zM6 6h2v2H6z",
  },
  chart: {
    base: "M2 13h5v9H2zM9 8h5v14H9zM16 3h5v19h-5z",
    shadow: "M5 15h2v7H5zM12 10h2v12h-2zM19 5h2v17h-2z",
    highlight: "M2 13h5v2H2zM9 8h5v2H9zM16 3h5v2h-5z",
  },
  shield: {
    base: "M5 2h14v2h3v9h-2v4h-3v3h-3v2h-4v-2H7v-3H4v-4H2V4h3z",
    shadow: "M6 5h12v2h2v6h-2v3h-3v3h-2v1h-2v-1H9v-3H6v-3H4V7h2z",
    highlight: "M5 2h14v1H5zM2 4h2v8H2zM4 13h2v3H4z",
    detail: "M11 7h2v6h-2zM11 15h2v2h-2z",
  },
  terminal: {
    base: "M3 3h18v2h2v13h-2v2H3v-2H1V5h2zM9 20h6v2H9zM6 22h12v1H6z",
    shadow: "M4 6h16v11H4zM20 5h3v13h-2v2H3v-2h17z",
    highlight: "M3 3h18v1H3zM1 5h2v12H1zM6 22h12v1H6z",
    detail: "M6 8h2v2h2v2H8v2H6v-2h2v-2H6zM12 14h5v1h-5z",
  },
  antenna: {
    base: "M10 8h4v4h-1v8h4v2H7v-2h4v-8h-1zM6 4h2v2H6v3H4V6h2zM16 4h2v2h2v3h-2V6h-2zM3 1h2v2H3v3H1v7h2v3h2v2H3v-2H1v-3H0V6h1V3h2zM19 1h2v2h2v3h1v7h-1v3h-2v2h-2v-2h2v-3h1V6h-1V3h-2z",
    shadow: "M12 10h2v2h-1v8h4v2h-5z",
    highlight: "M10 8h4v1h-4zM7 20h5v1H7zM3 1h2v1H3zM19 1h2v1h-2z",
  },
  peers: {
    base: "M9 1h6v1h1v5h-1v1H9V7H8V2h1zM11 8h2v3h5v3h-2v-1H8v1H6v-3h5zM3 14h6v1h1v6H9v1H3v-1H2v-6h1zM15 14h6v1h1v6h-1v1h-6v-1h-1v-6h1z",
    shadow: "M10 3h4v3h-4zM4 16h4v4H4zM16 16h4v4h-4z",
    highlight: "M9 1h6v1H9zM3 14h6v1H3zM15 14h6v1h-6z",
  },
  height: {
    base: "M11 1h2v2h2v2h2v2h-4v5h-2V7H7V5h2V3h2zM4 13h16v4H4zM4 19h16v4H4z",
    shadow: "M4 16h16v1H4zM17 13h3v4h-3zM4 22h16v1H4zM17 19h3v4h-3z",
    highlight: "M4 13h13v1H4zM4 19h13v1H4zM11 1h2v2h-2z",
    detail: "M6 15h2v1H6zM6 21h2v1H6z",
  },
  blocks: {
    base: "M11 1h2v1h2v1h2v1h2v1h2v1h1v12h-1v1h-2v1h-2v1h-2v1h-2v1h-2v-1H9v-1H7v-1H5v-1H3v-1H2V6h1V5h2V4h2V3h2V2h2z",
    shadow: "M12 11h2v-1h2V9h2V8h2V7h2v11h-1v1h-2v1h-2v1h-2v1h-2v1h-1z",
    highlight: "M11 2h2v1h2v1h2v1h2v1h2v1h-2v1h-2v1h-2v1h-2v1h-2v-1H9V9H7V8H5V7H3V6h2V5h2V4h2V3h2z",
    detail: "M11 11h1v11h-1z",
  },
  coffee: {
    base: "M3 7h14v2h4v1h2v7h-2v1h-4v2h-2v1H5v-1H3zM17 11v5h3v-5zM2 22h18v1H2zM6 1h1v2H6v2H5V3h1zM11 0h1v2h-1v3h-1V2h1z",
    shadow: "M13 9h4v11h-2v1H5v-2h8z",
    highlight: "M3 7h14v1H3zM3 9h2v9H3z",
  },
  chevronLeft: {
    base: "M13 3h2v2h-2v2h-2v2H9v2H7v2h2v2h2v2h2v2h2v2h-2v-2h-2v-2H9v-2H7v-2H5v-2h2V9h2V7h2V5h2z",
    shadow: "M5 11h2v2h2v2h2v2h2v2h2v2h-2v-2h-2v-2H9v-2H7v-2H5z",
    highlight: "M13 3h2v1h-2zM11 5h2v1h-2zM9 7h2v1H9zM7 9h2v1H7z",
  },
  chevronRight: {
    base: "M9 3h2v2h2v2h2v2h2v2h2v2h-2v2h-2v2h-2v2h-2v2H9v-2h2v-2h2v-2h2v-2h2v-2h-2V9h-2V7h-2V5H9z",
    shadow: "M17 11h2v2h-2v2h-2v2h-2v2h-2v2H9v-2h2v-2h2v-2h2v-2h2z",
    highlight: "M9 3h2v1H9zM11 5h2v1h-2zM13 7h2v1h-2zM15 9h2v1h-2z",
  },
} satisfies Record<string, Glyph>;

export type PixelIconName = keyof typeof glyphs;

/** Stepped silhouettes and restrained facets give a 16-bit feel at native 24px. */
export function PixelIcon({ name, ...props }: SVGProps<SVGSVGElement> & { name: PixelIconName }) {
  const glyph: Glyph = glyphs[name];
  return (
    <svg
      viewBox="0 0 24 24"
      width={24}
      height={24}
      fill="currentColor"
      shapeRendering="crispEdges"
      aria-hidden="true"
      focusable="false"
      data-slot="pixel-icon"
      {...props}
    >
      <path d={glyph.base} fillRule="evenodd" />
      <path d={glyph.shadow} fill="#000" opacity={0.28} />
      <path d={glyph.highlight} fill="#fff" opacity={0.65} />
      {glyph.detail ? <path d={glyph.detail} /> : null}
    </svg>
  );
}
