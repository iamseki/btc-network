import { Component, lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type ReactNode, } from "react";
import { Button } from "@/components/ui/button";
import { PixelIcon } from "@/components/ui/pixel-icon";
import type { LastRunCountryCountItem } from "@/lib/api/types";
import { getCountryGeoAnchor } from "@/lib/maps/world-map";
import type { GeographicGlobeHandle, GeographicMarker } from "../rendering/geographic-globe-scene";
const EARTH_IMAGE_URL = new URL("../../assets/earth-day.jpg", import.meta.url).href;
const GeographicGlobeScene = lazy(() => import("../rendering/geographic-globe-scene").then(module => ({ default: module.GeographicGlobeScene })));
const COUNTRY_LIMIT = 32;
type GlobeCountry = GeographicMarker & {
    country: string;
    nodeCount: number;
    rank: number;
};
type CountryGlobeProps = {
    countries: LastRunCountryCountItem[];
    playback: {
        isLive: boolean;
        playbackSnapshot: {
            successfulHandshakes: number;
        };
        finalSnapshot: {
            successfulHandshakes: number;
        };
    } | null;
    variant?: "analytics" | "preview";
    interactive?: boolean;
    summaryNodeCount?: number;
    paused?: boolean;
};
export function CountryGlobe({ countries, playback, variant = "analytics", interactive = true, summaryNodeCount, paused = false }: CountryGlobeProps) {
    const controls = useRef<GeographicGlobeHandle>(null);
    const container = useRef<HTMLDivElement>(null);
    const [width, setWidth] = useState(760);
    const [height, setHeight] = useState(420);
    const [canRender, setCanRender] = useState(false);
    const [reduced, setReduced] = useState(false);
    const [visible, setVisible] = useState(true);
    const [pageVisible, setPageVisible] = useState(true);
    const [contextLost, setContextLost] = useState(false);
    const [assetLoading, setAssetLoading] = useState(false);
    const [selected, setSelected] = useState<string | null>(null);
    const [hovered, setHovered] = useState<string | null>(null);
    const [retry, setRetry] = useState(0);
    const globeCountries = useMemo(() => buildGlobeCountries(countries), [countries]);
    const countryMap = useMemo(() => new Map(globeCountries.map(country => [country.id, country])), [globeCountries]);
    const populationRatio = playback
        ? Math.max(.08, progressRatio(playback.playbackSnapshot.successfulHandshakes, playback.finalSnapshot.successfulHandshakes))
        : 1;
    const visibleCount = Math.max(1, Math.ceil(globeCountries.length * populationRatio));
    const revealedCountries = useMemo(() => globeCountries.slice(0, visibleCount), [globeCountries, visibleCount]);
    const selectedCountry = countryMap.get(selected ?? "");
    const sceneCountries = useMemo(() => selectedCountry && !revealedCountries.some(country => country.id === selectedCountry.id)
        ? [...revealedCountries, selectedCountry]
        : revealedCountries, [revealedCountries, selectedCountry]);
    const activeCountry = countryMap.get(selected ?? hovered ?? "");
    const compact = width < 520;
    const renderWidth = compact ? Math.max(width, Math.round(height * 1.12)) : width;
    const frameClass = variant === "preview"
        ? "relative isolate min-h-[18rem] flex-1 overflow-hidden rounded-xl bg-black sm:min-h-[31rem]"
        : "relative isolate min-h-[22rem] flex-1 overflow-hidden rounded-xl bg-black sm:min-h-[26rem] lg:min-h-[30rem] xl:min-h-[34rem]";
    useEffect(() => {
        setCanRender(hasWebGlSupport());
        const motion = window.matchMedia?.("(prefers-reduced-motion: reduce)");
        const updateMotion = () => setReduced(motion?.matches ?? false);
        const updateVisibility = () => setPageVisible(!document.hidden);
        updateMotion();
        updateVisibility();
        motion?.addEventListener("change", updateMotion);
        document.addEventListener("visibilitychange", updateVisibility);
        return () => {
            motion?.removeEventListener("change", updateMotion);
            document.removeEventListener("visibilitychange", updateVisibility);
        };
    }, []);
    useEffect(() => {
        const element = container.current!;
        let observing = true;
        const resize = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(([entry]) => {
            if (!observing) return;
            setWidth(Math.max(320, Math.round(entry.contentRect.width)));
            setHeight(Math.max(192, Math.round(entry.contentRect.height)));
        });
        const intersection = typeof IntersectionObserver === "undefined" ? null : new IntersectionObserver(([entry]) => { if (observing) setVisible(entry.isIntersecting); });
        resize?.observe(element);
        intersection?.observe(element);
        return () => { observing = false; resize?.disconnect(); intersection?.disconnect(); };
    }, [retry]);
    useEffect(() => {
        if (selected && !countryMap.has(selected))
            setSelected(null);
        if (hovered && !sceneCountries.some(country => country.id === hovered))
            setHovered(null);
    }, [countryMap, sceneCountries, selected, hovered]);
    const focusCountry = useCallback((id: string) => {
        if (interactive)
            setSelected(id);
    }, [interactive]);
    async function retryGlobe() {
        try {
            const scene = await import("../rendering/geographic-globe-scene");
            scene.clearGlobeTexture(EARTH_IMAGE_URL);
        }
        catch {
            // A blocked renderer chunk keeps the data-only fallback available.
        }
        setContextLost(false);
        setRetry(value => value + 1);
    }
    const unavailable = (<GlobeFallback message="Globe unavailable. Country counts remain available below.">
      <Button type="button" variant="secondary" className="mt-3" onClick={() => void retryGlobe()}>Retry globe</Button>
    </GlobeFallback>);
    return (<section className="flex h-full min-w-0 flex-col" data-slot="country-globe">
      <div ref={container} className={frameClass} data-slot="globe-frame">
        <div role="img" aria-label="Interactive 3D globe of verified Bitcoin nodes aggregated by country" className="absolute inset-0 overflow-hidden">
          {globeCountries.length === 0 ? <GlobeFallback message="No country aggregates are available."/> : canRender ? (<div className="absolute inset-0 flex items-center justify-center">
              <div className="relative shrink-0" style={{ width: renderWidth, height }}>
                <GlobeErrorBoundary key={retry} fallback={unavailable}>
                  <Suspense fallback={<GlobeFallback message="Loading country globe."/>}>
                    <GeographicGlobeScene ref={controls} markers={sceneCountries} selected={selected} active={visible && pageVisible && !paused && !contextLost} reduced={reduced} compact={compact} interactive={interactive} rotationSpeed={playback?.isLive ? .22 : .14} textureUrl={EARTH_IMAGE_URL} onSelect={setSelected} onHover={setHovered} onContext={setContextLost} onLoading={setAssetLoading}/>
                  </Suspense>
                </GlobeErrorBoundary>
              </div>
            </div>) : <GlobeFallback message="WebGL unavailable. Country counts and selection remain available below."/>}
        </div>
        {assetLoading ? <div className="pointer-events-none absolute inset-0 z-[1] grid place-items-center bg-background/80 text-sm text-platinum" role="status">Loading country globe.</div> : null}
        {contextLost ? <div className="absolute inset-0 z-[1] grid place-items-center bg-background/90 p-6 text-center text-sm text-platinum" role="status">Graphics context lost. Waiting for recovery; country counts remain available below.</div> : null}
        {interactive ? (<div data-slot="globe-toolbar" className="absolute right-2 top-2 z-[2] flex items-center gap-1 rounded-lg bg-background/70 p-1 sm:right-3 sm:top-3">
            <GlobeControl label="Zoom out globe" onClick={() => controls.current?.zoom(1.12)}><span aria-hidden="true" className="font-display text-sm">−</span></GlobeControl>
            <GlobeControl label="Zoom in globe" onClick={() => controls.current?.zoom(.88)}><span aria-hidden="true" className="font-display text-sm">+</span></GlobeControl>
            <GlobeControl label="Reset globe view" onClick={() => { setSelected(null); setHovered(null); controls.current?.reset(); }}><PixelIcon name="refresh" className="size-4"/></GlobeControl>
          </div>) : null}
        <div data-slot="globe-summary" className="absolute left-2 top-2 z-[2] max-w-[calc(100%-10rem)] px-2.5 py-2 sm:left-3 sm:top-3 sm:max-w-none">
          <p className="font-mono text-[10px] uppercase tracking-[.16em] text-primary">{activeCountry?.country ?? "Crawler sweep"}</p>
          <p className="mt-1 font-mono text-sm text-foreground">{activeCountry ? `${formatCount(activeCountry.nodeCount)} nodes` : summaryNodeCount !== undefined ? `${formatCount(summaryNodeCount)} crawled` : `${Math.round(populationRatio * 100)}% populated`}</p>
          <p className="mt-1 hidden text-[11px] text-muted-foreground sm:block">{activeCountry ? `Rank ${activeCountry.rank} of ${globeCountries.length}` : "Drag rotate · wheel zoom"}</p>
        </div>
        <div data-slot="globe-footer" className="pointer-events-none absolute bottom-2 left-2 right-2 hidden justify-end px-3 py-2 sm:flex">
          <p className="font-mono text-[10px] uppercase tracking-[.16em] text-primary">{Math.round(populationRatio * 100)}% replay populated</p>
        </div>
      </div>
      {variant === "analytics" ? <p className="mt-2 text-xs leading-5 text-muted-foreground">Country totals at representative locations. Individual node coordinates and peer connections are not shown.</p> : null}
      <div className="mt-2 grid grid-cols-3 gap-2 sm:mt-3">
        {globeCountries.slice(0, 3).map(country => <CountryShortcut key={country.id} country={country} interactive={interactive} selected={selected === country.id} onClick={() => focusCountry(country.id)}/>)}
      </div>
      {interactive && globeCountries.length ? (<details className="mt-3 min-w-0">
          <summary className="min-h-11 cursor-pointer font-mono text-xs leading-6 text-platinum">View country data</summary>
          <div role="region" aria-label="Country aggregate data" tabIndex={0} className="max-h-80 overflow-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead><tr><th className="py-2">Country</th><th className="py-2 text-right">Verified nodes</th></tr></thead>
              <tbody>{globeCountries.map(country => <tr key={country.id} className="border-t border-border">
                <td><button type="button" className="min-h-11 cursor-pointer px-2 text-primary" aria-label={`Select ${country.country}`} aria-pressed={selected === country.id} onClick={() => focusCountry(country.id)}>{country.country}</button></td>
                <td className="py-2 text-right tabular-nums">{formatCount(country.nodeCount)}</td>
              </tr>)}</tbody>
            </table>
          </div>
        </details>) : null}
    </section>);
}
class GlobeErrorBoundary extends Component<{
    children: ReactNode;
    fallback: ReactNode;
}, {
    failed: boolean;
}> {
    state = { failed: false };
    static getDerivedStateFromError() { return { failed: true }; }
    render() { return this.state.failed ? this.props.fallback : this.props.children; }
}
function CountryShortcut({ country, interactive, onClick, selected = false, }: {
    country: GlobeCountry;
    interactive: boolean;
    onClick: () => void;
    selected?: boolean;
}) {
    const content = (<>
      <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-muted-foreground">
        <span className="block truncate">{country.country}</span>
      </p>
      <p className="mt-1 truncate font-mono text-xs text-foreground sm:text-sm">{formatCount(country.nodeCount)}</p>
    </>);
    if (!interactive) {
        return (<div data-slot="country-shortcut" className="rounded-[9px] border border-border/70 bg-background/48 px-2.5 py-2 text-left sm:px-3">
        {content}
      </div>);
    }
    return (<button type="button" data-slot="country-shortcut" aria-pressed={selected} className="min-h-11 cursor-pointer rounded-[9px] border border-border/70 bg-background/48 px-2.5 py-2 text-left outline-none transition-colors hover:border-primary/35 hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring sm:px-3" onClick={onClick}>
      {content}
    </button>);
}
function GlobeControl({ children, label, onClick, }: {
    children: ReactNode;
    label: string;
    onClick: () => void;
}) {
    return (<Button type="button" variant="ghost" size="sm" className="size-11 rounded-md px-0" aria-label={label} title={label} onClick={onClick}>
      {children}
    </Button>);
}
function GlobeFallback({ message, children }: {
    message: string;
    children?: ReactNode;
}) {
    return (<div className="relative z-[1] flex min-h-[22rem] items-center justify-center px-4 text-center sm:min-h-[26rem] sm:px-6">
      <div data-slot="globe-fallback" className="max-w-sm rounded-[12px] border border-primary/20 bg-background/72 p-4">
        <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-primary">
          Country view
        </p>
        <p className="mt-2 text-sm leading-6 text-muted-foreground">{message}</p>
        {children}
      </div>
    </div>);
}
function buildGlobeCountries(countries: LastRunCountryCountItem[]): GlobeCountry[] {
    return countries.flatMap(country => {
        const code = country.country.trim().toUpperCase();
        const anchor = getCountryGeoAnchor(code);
        if (!anchor || !Number.isFinite(country.nodeCount) || country.nodeCount < 0)
            return [];
        return [{ id: code.toLowerCase(), label: code, country: code, value: country.nodeCount, nodeCount: country.nodeCount, lat: anchor.lat, lon: anchor.lon }];
    }).sort((left, right) => right.value - left.value).slice(0, COUNTRY_LIMIT).map((country, index) => ({ ...country, rank: index + 1 }));
}
function hasWebGlSupport() {
    if (typeof navigator !== "undefined" && navigator.userAgent.toLowerCase().includes("jsdom"))
        return false;
    try {
        const context = document.createElement("canvas").getContext("webgl2");
        if (!context)
            return false;
        context.getExtension("WEBGL_lose_context")?.loseContext();
        return true;
    }
    catch {
        return false;
    }
}
function progressRatio(current: number, total: number) {
    return total > 0 ? Math.max(0, Math.min(1, current / total)) : 0;
}
function formatCount(value: number) { return value.toLocaleString(); }
