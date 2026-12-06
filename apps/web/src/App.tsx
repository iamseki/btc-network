import { useEffect, useState } from "react";

import { appPages, type AppPageId } from "./app/page-registry";
import { prependLogEvent } from "./app/log-events";
import {
  CrawlerLiveSignal,
  CrawlerPulseButton,
  useCrawlerSignalPlayback,
} from "./components/crawler-live-signal";
import { SessionLogPanel } from "./components/session-log-panel";
import { TextInput } from "./components/ui/text-input";
import { PixelIcon, type PixelIconName } from "./components/ui/pixel-icon";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarNavButton,
  SidebarTrigger,
} from "./components/ui/sidebar";
import { BlocksPage } from "./pages/blocks-page";
import { ConnectionPage } from "./pages/connection-page";
import { CrawlerRunsPage, type CrawlerRunsPanel } from "./pages/crawler-runs-page";
import { HeadersPage } from "./pages/headers-page";
import {
  NetworkAnalyticsPage,
  type NetworkAnalyticsPanel,
} from "./pages/network-analytics-page";
import { PeerToolsPage } from "./pages/peer-tools-page";
import { ApiPage, type ApiPanel } from "./pages/api-page";
import { RiskPage } from "./pages/risk-page";
import { StatusPage } from "./pages/status-page";
import { getAppClient } from "./lib/api";
import type {
  AddrResult,
  BlockDownloadResult,
  BlockSummary,
  CrawlRunDetail,
  HandshakeResult,
  LastBlockHeightProgress,
  LastBlockHeightResult,
  LastRunCountryCountItem,
  PingResult,
  UiLogEvent,
} from "./lib/api/types";
import { analyticsModeLabel, isDemoModeEnabled } from "./lib/runtime-config";

const defaultNode = "seed.bitnodes.io:8333";
const pageIcons = {
  api: "terminal",
  "crawler-runs": "peers",
  "network-analytics": "chart",
  risk: "shield",
  status: "antenna",
  connection: "antenna",
  "peer-tools": "peers",
  headers: "height",
  blocks: "blocks",
} satisfies Record<AppPageId, PixelIconName>;
const sampleBlockHash =
  "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
const DEFAULT_SUPPORT_URL = "https://buymeacoffee.com/chseki";
const supportUrl = import.meta.env.VITE_SUPPORT_URL?.trim() || DEFAULT_SUPPORT_URL;
const analyticsLabel = analyticsModeLabel();
const LATEST_RUN_PHASE_FILTER = { phase: "any" as const };
const NAV_STORAGE_KEY = "btc-network:app-nav:v1";

type StoredNavigationState = {
  selectedPage?: AppPageId;
  crawlerRunsPanel?: CrawlerRunsPanel;
  networkAnalyticsPanel?: NetworkAnalyticsPanel;
  apiPanel?: ApiPanel;
};

function pageFromBrowserPath(pathname: string): AppPageId {
  if (pathname === "/status") {
    return "status";
  }

  return "network-analytics";
}

function browserPathForPage(page: AppPageId): string {
  if (page === "status") {
    return "/status";
  }

  return "/";
}

function initialNavigationState(): Required<StoredNavigationState> {
  return {
    selectedPage: pageFromBrowserPath(window.location.pathname),
    crawlerRunsPanel: "overview" as CrawlerRunsPanel,
    networkAnalyticsPanel: "overview" as NetworkAnalyticsPanel,
    apiPanel: "docs" as ApiPanel,
  };
}

function persistNavigationState(state: Required<StoredNavigationState>) {
  try {
    window.localStorage.setItem(NAV_STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Ignore storage failures; navigation still works for the active session.
  }
}

export function App() {
  const [initialNav] = useState(initialNavigationState);
  const [selectedPage, setSelectedPage] = useState<AppPageId>(initialNav.selectedPage);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(true);
  const [crawlerRunsPanel, setCrawlerRunsPanel] = useState<CrawlerRunsPanel>(initialNav.crawlerRunsPanel);
  const [networkAnalyticsPanel, setNetworkAnalyticsPanel] =
    useState<NetworkAnalyticsPanel>(initialNav.networkAnalyticsPanel);
  const [apiPanel, setApiPanel] = useState<ApiPanel>(initialNav.apiPanel);
  const [client] = useState(() => getAppClient());
  const [node, setNode] = useState(defaultNode);
  const [events, setEvents] = useState<UiLogEvent[]>(() => [
    {
      at: new Date().toISOString(),
      level: "info" as const,
      message: "Frontend loaded. Desktop mode exposes real handshake, ping, and last block height flows.",
    },
  ]);
  const [isSessionLogOpen, setIsSessionLogOpen] = useState(false);

  const [lastHandshake, setLastHandshake] = useState<HandshakeResult | null>(null);
  const [isHandshaking, setIsHandshaking] = useState(false);
  const [handshakeError, setHandshakeError] = useState<string | null>(null);

  const [lastPing, setLastPing] = useState<PingResult | null>(null);
  const [isPinging, setIsPinging] = useState(false);
  const [pingError, setPingError] = useState<string | null>(null);
  const [lastAddrResult, setLastAddrResult] = useState<AddrResult | null>(null);
  const [isGettingAddr, setIsGettingAddr] = useState(false);
  const [addrError, setAddrError] = useState<string | null>(null);

  const [lastBlockHeight, setLastBlockHeight] = useState<LastBlockHeightResult | null>(null);
  const [heightError, setHeightError] = useState<string | null>(null);
  const [lastBlockHeightProgress, setLastBlockHeightProgress] =
    useState<LastBlockHeightProgress | null>(null);
  const [isLoadingLastBlockHeight, setIsLoadingLastBlockHeight] = useState(false);

  const [blockHash, setBlockHash] = useState(sampleBlockHash);
  const [downloadPath, setDownloadPath] = useState("");
  const [blockSummary, setBlockSummary] = useState<BlockSummary | null>(null);
  const [downloadResult, setDownloadResult] = useState<BlockDownloadResult | null>(null);
  const [isLoadingBlock, setIsLoadingBlock] = useState(false);
  const [isDownloadingBlock, setIsDownloadingBlock] = useState(false);
  const [blockError, setBlockError] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [latestCrawlerPreview, setLatestCrawlerPreview] = useState<CrawlRunDetail | null>(null);
  const [latestCrawlerPreviewCountries, setLatestCrawlerPreviewCountries] = useState<LastRunCountryCountItem[]>([]);
  const [riskTopicFilter, setRiskTopicFilter] = useState("");
  const [isLoadingCrawlerPreview, setIsLoadingCrawlerPreview] = useState(false);
  const [isCrawlerPreviewOpen, setIsCrawlerPreviewOpen] = useState(false);
  const [isCrawlerPreviewRendered, setIsCrawlerPreviewRendered] = useState(false);
  const [isCrawlerPreviewVisible, setIsCrawlerPreviewVisible] = useState(false);

  const page = appPages.find((entry) => entry.id === selectedPage)!;
  const currentPageIcon = pageIcons[selectedPage];
  const isMobileSidebarOpen = !sidebarCollapsed;
  const analyticsPages = appPages.filter(
    (entry) => entry.group === "network-analytics" && entry.showInSidebar !== false,
  );
  const peerPages = appPages.filter((entry) => entry.group === "peer-tools");
  const showsNodeContext = page.group === "peer-tools";
  const desktopShellClass = sidebarCollapsed
    ? "md:grid-cols-[72px_minmax(0,1fr)]"
    : "md:grid-cols-[252px_minmax(0,1fr)]";
  const currentSubnav =
    selectedPage === "network-analytics"
        ? {
            label: "Network Analytics Views",
            items: [
              { id: "overview", title: "Overview" },
              { id: "status", title: "Status" },
              { id: "crawler-runs", title: "Crawler Runs" },
            ] satisfies { id: NetworkAnalyticsPanel; title: string }[],
          activeItem: networkAnalyticsPanel,
          onSelect: (panel: string) => setNetworkAnalyticsPanel(panel as NetworkAnalyticsPanel),
        }
      : selectedPage === "crawler-runs"
        ? {
            label: "Crawler Runs Views",
            items: [
              { id: "overview", title: "Overview" },
              { id: "checkpoints", title: "Checkpoints" },
              { id: "failures", title: "Failures" },
              { id: "network", title: "Network" },
            ] satisfies { id: CrawlerRunsPanel; title: string }[],
            activeItem: crawlerRunsPanel,
            onSelect: (panel: string) => setCrawlerRunsPanel(panel as CrawlerRunsPanel),
          }
        : selectedPage === "api"
          ? {
              label: "API Views",
              items: [
                { id: "docs", title: "Docs" },
                { id: "agent-guide", title: "Agent Guide" },
                { id: "overview", title: "Overview" },
                { id: "access", title: "Access" },
              ] satisfies { id: ApiPanel; title: string }[],
              activeItem: apiPanel,
              onSelect: (panel: string) => setApiPanel(panel as ApiPanel),
            }
        : null;
  const currentSubnavItemTitle =
    selectedPage === "risk"
      ? "Risk Library"
      : currentSubnav?.items.find((item) => item.id === currentSubnav.activeItem)?.title ?? page.title;
  const showsCrawlerPreviewControl = selectedPage !== "risk";
  const crawlerPreviewPlayback = useCrawlerSignalPlayback(latestCrawlerPreview);

  function selectPage(nextPage: AppPageId) {
    applySelectedPage(nextPage);
    const nextPath = browserPathForPage(nextPage);
    if (window.location.pathname !== nextPath) {
      window.history.pushState({}, "", nextPath);
    }
  }

  function applySelectedPage(nextPage: AppPageId) {
    setSelectedPage(nextPage);
    setIsCrawlerPreviewOpen(false);

    if (nextPage === "network-analytics") {
      setNetworkAnalyticsPanel("overview");
    }

    if (nextPage === "crawler-runs") {
      setCrawlerRunsPanel("overview");
    }

    if (nextPage === "api") {
      setApiPanel("docs");
    }

    if (window.innerWidth < 768) {
      setSidebarCollapsed(true);
    }
  }

  function pushEvent(level: "info" | "warn" | "error", message: string) {
    setEvents((current) =>
      prependLogEvent(current, {
        at: new Date().toISOString(),
        level,
        message,
      }),
    );
  }

  function clearEvents() {
    setEvents([]);
  }

  useEffect(() => {
    function handlePopState() {
      applySelectedPage(pageFromBrowserPath(window.location.pathname));
    }

    window.addEventListener("popstate", handlePopState);
    return () => {
      window.removeEventListener("popstate", handlePopState);
    };
  }, []);

  useEffect(() => {
    persistNavigationState({
      selectedPage,
      crawlerRunsPanel,
      networkAnalyticsPanel,
      apiPanel,
    });
  }, [apiPanel, crawlerRunsPanel, networkAnalyticsPanel, selectedPage]);

  useEffect(() => {
    let cancelled = false;

    void client.getSuggestedBlockDownloadPath(blockHash).then((nextPath) => {
      if (!cancelled) {
        setDownloadPath(nextPath);
      }
    });

    return () => {
      cancelled = true;
    };
  }, [blockHash, client]);

  useEffect(() => {
    if (showsNodeContext) {
      setIsCrawlerPreviewOpen(false);
      setLatestCrawlerPreviewCountries([]);
      return;
    }

    let cancelled = false;
    setIsLoadingCrawlerPreview(true);

    void (async () => {
      try {
        const [runs, nextCountries] = await Promise.all([
          client.listCrawlRuns(1),
          client.listLastRunCountries(32, LATEST_RUN_PHASE_FILTER),
        ]);
        const latestRun = runs[0] ?? null;
        const nextDetail = latestRun ? await client.getCrawlRun(latestRun.runId) : null;

        if (!cancelled) {
          setLatestCrawlerPreview(nextDetail);
          setLatestCrawlerPreviewCountries(nextCountries);
        }
      } catch {
        if (!cancelled) {
          setLatestCrawlerPreview(null);
          setLatestCrawlerPreviewCountries([]);
        }
      } finally {
        if (!cancelled) {
          setIsLoadingCrawlerPreview(false);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [client, showsNodeContext]);

  useEffect(() => {
    if (isCrawlerPreviewOpen) {
      setIsCrawlerPreviewRendered(true);
      setIsCrawlerPreviewVisible(false);

      const timeout = window.setTimeout(() => {
        setIsCrawlerPreviewVisible(true);
      }, 24);

      return () => {
        window.clearTimeout(timeout);
      };
    }

    setIsCrawlerPreviewVisible(false);

    if (!isCrawlerPreviewRendered) {
      return;
    }

    const timeout = window.setTimeout(() => {
      setIsCrawlerPreviewRendered(false);
    }, 220);

    return () => {
      window.clearTimeout(timeout);
    };
  }, [isCrawlerPreviewOpen, isCrawlerPreviewRendered]);

  function openNetworkAnalyticsFromPreview() {
    applySelectedPage("network-analytics");
    if (window.location.pathname !== "/") {
      window.history.pushState({}, "", "/");
    }
    setNetworkAnalyticsPanel("overview");
  }

  async function handleHandshake() {
    setIsHandshaking(true);
    setHandshakeError(null);
    setLastHandshake(null);
    pushEvent("info", `Running handshake against ${node}`);

    try {
      const result = await client.handshake({ node });
      setLastHandshake(result);
      pushEvent(
        "info",
        `Handshake complete. Services: ${result.serviceNames.join(", ")}. Peer start height: ${result.startHeight}`,
      );
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setHandshakeError(message);
      pushEvent("error", `Handshake failed: ${message}`);
    } finally {
      setIsHandshaking(false);
    }
  }

  async function handleGetLastBlockHeight() {
    setIsLoadingLastBlockHeight(true);
    setHeightError(null);
    setLastBlockHeightProgress(null);
    pushEvent("info", `Fetching last block height from ${node}`);

    try {
      const result = await client.getLastBlockHeight(node, (progress) => {
        setLastBlockHeightProgress(progress);
      });
      setLastBlockHeight(result);
      pushEvent(
        "info",
        `Last block height: ${result.height} (${result.rounds} rounds, ${result.elapsedMs}ms)`,
      );
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setHeightError(message);
      setLastBlockHeightProgress(null);
      pushEvent("error", `Last block height failed: ${message}`);
    } finally {
      setIsLoadingLastBlockHeight(false);
    }
  }

  async function handlePing() {
    setIsPinging(true);
    setPingError(null);
    pushEvent("info", `Sending ping to ${node}`);

    try {
      const result = await client.ping(node);
      setLastPing(result);
      pushEvent("info", `Ping complete. Echoed nonce: ${result.echoedNonce}`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setPingError(message);
      pushEvent("error", `Ping failed: ${message}`);
    } finally {
      setIsPinging(false);
    }
  }

  async function handleGetAddr() {
    setIsGettingAddr(true);
    setAddrError(null);
    pushEvent("info", `Fetching peer addresses from ${node}`);

    try {
      const result = await client.getAddr(node);
      setLastAddrResult(result);
      pushEvent("info", `Received ${result.addresses.length} peer addresses`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setAddrError(message);
      pushEvent("error", `Peer address fetch failed: ${message}`);
    } finally {
      setIsGettingAddr(false);
    }
  }

  async function handleGetBlock() {
    setIsLoadingBlock(true);
    setBlockError(null);
    setBlockSummary(null);
    pushEvent("info", `Fetching block ${blockHash} from ${node}`);

    try {
      const result = await client.getBlock(node, blockHash);
      setBlockSummary(result);
      pushEvent("info", `Loaded block ${result.hash} with ${result.txCount} transactions`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setBlockError(message);
      pushEvent("error", `Block fetch failed: ${message}`);
    } finally {
      setIsLoadingBlock(false);
    }
  }

  async function handleDownloadBlock() {
    setIsDownloadingBlock(true);
    setDownloadError(null);
    setDownloadResult(null);
    pushEvent("info", `Downloading block ${blockHash} from ${node}`);

    try {
      const result = await client.downloadBlock({
        node,
        hash: blockHash,
        outputPath: downloadPath,
      });
      setDownloadResult(result);
      pushEvent("info", `Saved block record to ${result.outputPath}`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setDownloadError(message);
      pushEvent("error", `Block download failed: ${message}`);
    } finally {
      setIsDownloadingBlock(false);
    }
  }

  return (
    <div className="min-h-screen bg-background text-foreground">
      <div className={`relative min-h-screen md:grid md:w-full ${desktopShellClass}`}>
        {isCrawlerPreviewRendered && latestCrawlerPreview ? (
          <div className="fixed inset-0 z-30 flex items-end justify-center p-2 sm:p-4 md:items-center md:p-6">
            <button
              type="button"
              aria-label="Close latest snapshot preview"
              className={`absolute inset-0 bg-background/55 backdrop-blur-sm transition-opacity duration-300 ${
                isCrawlerPreviewVisible ? "opacity-100" : "opacity-0"
              }`}
              onClick={() => setIsCrawlerPreviewOpen(false)}
            />
            <div
              className={`relative z-10 max-h-[calc(100svh-4.5rem)] w-full max-w-5xl overflow-y-auto rounded-t-[16px] border border-border/80 bg-card/96 p-2 shadow-[0_30px_80px_rgba(0,0,0,0.45)] transform-gpu transition-[opacity,transform,filter] duration-300 ease-out md:max-h-[calc(100vh-3rem)] md:rounded-[12px] ${
                isCrawlerPreviewVisible
                  ? "translate-y-0 scale-100 opacity-100 blur-0"
                  : "translate-y-6 scale-[0.96] opacity-0 blur-[6px]"
              }`}
            >
              <div className="flex items-center justify-between gap-3 px-2 py-2 md:hidden">
                <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-muted-foreground">
                  Latest Snapshot Preview
                </p>
                <button
                  type="button"
                  aria-label="Back to current page"
                  className="inline-flex h-8 items-center rounded-md border border-border/70 bg-background/60 px-3 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-foreground"
                  onClick={() => setIsCrawlerPreviewOpen(false)}
                >
                  Back
                </button>
              </div>
              <CrawlerLiveSignal
                detail={latestCrawlerPreview}
                playback={crawlerPreviewPlayback}
                countries={latestCrawlerPreviewCountries}
              />
              <div className="flex justify-end px-2 pb-2">
                <button
                  type="button"
                  aria-label="Open network analytics from snapshot"
                  className="inline-flex h-10 items-center rounded-lg border border-primary/25 bg-primary/10 px-4 text-[11px] font-semibold uppercase tracking-[0.14em] text-primary shadow-[0_0_0_1px_rgba(245,158,11,0.10)] transition-colors hover:bg-primary/14"
                  onClick={openNetworkAnalyticsFromPreview}
                >
                  Open Network Analytics
                </button>
              </div>
            </div>
          </div>
        ) : null}

        {isMobileSidebarOpen ? (
          <button
            type="button"
            aria-label="Close navigation overlay"
            className="fixed inset-0 z-10 bg-background/65 backdrop-blur-sm md:hidden"
            onClick={() => setSidebarCollapsed(true)}
          />
        ) : null}

        <Sidebar
          className={`fixed inset-y-0 left-0 z-20 w-[252px] transition-transform duration-200 ease-out ${
            isMobileSidebarOpen ? "visible translate-x-0" : "invisible -translate-x-full"
          } shadow-[0_24px_48px_rgba(10,10,10,0.45)] md:visible md:sticky md:top-0 md:h-screen md:w-auto md:translate-x-0 md:shadow-none`}
        >
          <SidebarContent className="space-y-3 py-2">
            <SidebarGroup label={undefined}>
              <div
                className={
                  sidebarCollapsed
                    ? "flex justify-center px-2"
                    : "flex items-center justify-between px-3"
                }
              >
                {sidebarCollapsed ? null : (
                  <p className="font-display text-[9px] leading-5 uppercase text-muted-foreground">
                    Menu
                  </p>
                )}
                <SidebarTrigger
                  collapsed={sidebarCollapsed}
                  className="shrink-0"
                  onClick={() => setSidebarCollapsed((current) => !current)}
                />
              </div>
              <SidebarGroup label={sidebarCollapsed ? undefined : "Network Analytics"}>
                <nav className="grid gap-1.5" aria-label="Network analytics">
                  {analyticsPages.map((entry) => (
                    <PageNavButton
                      key={entry.id}
                      entry={entry}
                      collapsed={sidebarCollapsed}
                      selectedPage={selectedPage}
                      onSelect={selectPage}
                    />
                  ))}
                </nav>
              </SidebarGroup>
              <SidebarGroup label={sidebarCollapsed ? undefined : "Peer Tools"}>
                <nav className="grid gap-1.5" aria-label="Peer tools">
                  {peerPages.map((entry) => (
                    <PageNavButton
                      key={entry.id}
                      entry={entry}
                      collapsed={sidebarCollapsed}
                      selectedPage={selectedPage}
                      onSelect={selectPage}
                    />
                  ))}
                </nav>
              </SidebarGroup>
            </SidebarGroup>
          </SidebarContent>

          <SidebarFooter>
            {supportUrl ? (
              <a
                href={supportUrl}
                target="_blank"
                rel="noreferrer"
                className={
                  sidebarCollapsed
                    ? "flex min-h-11 items-center justify-center rounded-lg text-muted-foreground transition-colors hover:bg-muted hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    : "flex min-h-11 items-center gap-3 rounded-lg px-3 py-2 text-left text-muted-foreground transition-colors hover:bg-muted hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                }
                aria-label="Buy Me a Coffee"
                title="Buy Me a Coffee and help fund analytics, research, and public infrastructure."
              >
                <span className="flex size-6 shrink-0 items-center justify-center text-primary">
                  <PixelIcon name="coffee" />
                </span>
                {sidebarCollapsed ? null : (
                  <span className="min-w-0">
                    <span className="block font-display text-[9px] leading-5 uppercase text-foreground">
                      Buy Me a Coffee
                    </span>
                    <span className="block text-xs leading-5 text-muted-foreground">
                      Help fund analytics, research, and public infrastructure.
                    </span>
                  </span>
                )}
              </a>
            ) : null}
          </SidebarFooter>
        </Sidebar>

        <main className="flex min-h-screen min-w-0 flex-col bg-background md:col-start-2">
          <header data-slot="app-header" className="observatory-theme sticky top-0 z-10 border-b border-border bg-background/95 px-3 py-3 backdrop-blur md:px-4">
            <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-2 xl:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] xl:gap-x-6">
              <div className={`order-1 flex min-w-0 items-center gap-2 xl:col-start-1 ${showsNodeContext ? "col-span-2 xl:col-span-1" : ""}`}>
                  <SidebarTrigger
                    collapsed={sidebarCollapsed}
                    className="shrink-0 md:hidden"
                    aria-label={sidebarCollapsed ? "Open navigation" : "Close navigation"}
                    onClick={() => setSidebarCollapsed((current) => !current)}
                  />
                  <span className="hidden shrink-0 text-primary sm:block">
                    <PixelIcon name={currentPageIcon} />
                  </span>
                  <div className="min-w-0">
                    <p className="truncate font-display text-[10px] leading-5 text-platinum sm:text-[11px]">{page.title}</p>
                    <p
                      data-testid="page-subview-label"
                      className="truncate font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground"
                    >
                      {currentSubnavItemTitle}
                    </p>
                  </div>
                </div>
              {currentSubnav ? (
                <nav
                  aria-label={currentSubnav.label}
                  className="order-3 col-span-2 min-w-0 overflow-x-auto xl:order-2 xl:col-span-1 xl:col-start-2"
                >
                  <div className="flex min-w-max items-center gap-1 py-1">
                    {currentSubnav.items.map((item) => (
                      <button
                        key={item.id}
                        type="button"
                        aria-current={item.id === currentSubnav.activeItem ? "page" : undefined}
                        className={`relative inline-flex min-h-11 shrink-0 cursor-pointer items-center rounded-lg border border-transparent px-2 py-2 font-display text-[9px] leading-5 transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset active:translate-y-0.5 active:shadow-[0_1px_0_#050505] sm:px-3 ${
                          item.id === currentSubnav.activeItem
                            ? "border-[#d59b14] bg-primary text-primary-foreground shadow-[0_3px_0_#8b6210,inset_0_1px_0_#ffffff40]"
                            : "text-platinum hover:bg-muted hover:text-platinum-strong"
                        }`}
                        onClick={() => currentSubnav.onSelect(item.id)}
                      >
                        {item.title}
                      </button>
                    ))}
                  </div>
                </nav>
              ) : selectedPage === "risk" ? (
                <div className="order-3 col-span-2 min-w-0 xl:order-2 xl:col-span-1 xl:col-start-2">
                  <div className="relative w-full sm:max-w-sm xl:w-80">
                    <PixelIcon name="search" className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-platinum" />
                    <TextInput
                      aria-label="Filter risk topics"
                      className="h-11 rounded-lg pl-12 pr-3 text-sm"
                      placeholder="Filter topics"
                      value={riskTopicFilter}
                      onChange={(event) => setRiskTopicFilter(event.target.value)}
                    />
                  </div>
                </div>
              ) : null}
              <div className={`order-2 min-w-0 xl:order-3 xl:col-start-3 xl:justify-self-end ${showsNodeContext ? "col-span-2 xl:col-span-1" : "justify-self-end"}`}>
                {showsNodeContext ? (
                  <div className="max-w-full break-all font-mono text-xs leading-5 text-platinum xl:max-w-[24rem]">
                    {node}
                  </div>
                ) : selectedPage === "risk" ? (
                  <div id="risk-header-actions" className="flex min-h-11 items-center justify-end empty:hidden" />
                ) : showsCrawlerPreviewControl && (latestCrawlerPreview || isLoadingCrawlerPreview) ? (
                  <CrawlerPulseButton
                    summary={
                      crawlerPreviewPlayback?.currentSummary ??
                      crawlerPreviewPlayback?.finalSummary ??
                      latestCrawlerPreview?.run ??
                      null
                    }
                    live={crawlerPreviewPlayback?.isLive ?? false}
                    demo={isDemoModeEnabled()}
                    expanded={isCrawlerPreviewOpen}
                    disabled={!latestCrawlerPreview}
                    ariaLabel={
                      isCrawlerPreviewOpen
                        ? "Hide latest snapshot preview"
                        : "Show latest snapshot preview"
                    }
                    onClick={() => {
                      if (latestCrawlerPreview) {
                        setIsCrawlerPreviewOpen((current) => !current);
                      }
                    }}
                  />
                ) : (
                  <div className="sr-only font-mono text-[10px] text-muted-foreground sm:not-sr-only">
                    {analyticsLabel}
                  </div>
                )}
              </div>
            </div>
          </header>

          <div className="flex min-h-0 flex-1 flex-col">
            <div className="grid flex-1 gap-4 p-3 md:gap-6 md:p-4 lg:p-6">
              {selectedPage === "crawler-runs" ? (
                <CrawlerRunsPage
                  client={client}
                  activePanel={crawlerRunsPanel}
                  onPanelChange={setCrawlerRunsPanel}
                  showPanelNav={false}
                />
              ) : null}

              {selectedPage === "network-analytics" ? (
                networkAnalyticsPanel === "status" ? (
                  <StatusPage client={client} />
                ) : networkAnalyticsPanel === "crawler-runs" ? (
                  <CrawlerRunsPage
                    client={client}
                    activePanel={crawlerRunsPanel}
                    onPanelChange={setCrawlerRunsPanel}
                  />
                ) : (
                  <NetworkAnalyticsPage
                    client={client}
                    onOpenApiPage={() => selectPage("api")}
                    onOpenAgentGuidePage={() => {
                      selectPage("api");
                      setApiPanel("agent-guide");
                    }}
                    onOpenStatusPage={() => setNetworkAnalyticsPanel("status")}
                  />
                )
              ) : null}

              {selectedPage === "risk" ? (
                <RiskPage
                  client={client}
                  topicFilter={riskTopicFilter}
                  onTopicFilterChange={setRiskTopicFilter}
                />
              ) : null}

              {selectedPage === "status" ? <StatusPage client={client} /> : null}

              {selectedPage === "api" ? (
                <ApiPage
                  client={client}
                  activePanel={apiPanel}
                  onPanelChange={setApiPanel}
                  showPanelNav={false}
                />
              ) : null}

              {selectedPage === "connection" ? (
                <ConnectionPage
                  node={node}
                  lastHandshake={lastHandshake}
                  isRunning={isHandshaking}
                  error={handshakeError}
                  onNodeChange={setNode}
                  onHandshake={handleHandshake}
                />
              ) : null}

              {selectedPage === "peer-tools" ? (
                <PeerToolsPage
                  node={node}
                  lastPing={lastPing}
                  lastAddrResult={lastAddrResult}
                  isPinging={isPinging}
                  isGettingAddr={isGettingAddr}
                  pingError={pingError}
                  addrError={addrError}
                  onPing={handlePing}
                  onGetAddr={handleGetAddr}
                />
              ) : null}

              {selectedPage === "headers" ? (
                <HeadersPage
                  node={node}
                  lastBlockHeight={lastBlockHeight}
                  lastBlockHeightProgress={lastBlockHeightProgress}
                  error={heightError}
                  isLoadingLastBlockHeight={isLoadingLastBlockHeight}
                  onGetLastBlockHeight={handleGetLastBlockHeight}
                />
              ) : null}

              {selectedPage === "blocks" ? (
                <BlocksPage
                  node={node}
                  blockHash={blockHash}
                  downloadPath={downloadPath}
                  blockSummary={blockSummary}
                  downloadResult={downloadResult}
                  isLoadingBlock={isLoadingBlock}
                  isDownloadingBlock={isDownloadingBlock}
                  blockError={blockError}
                  downloadError={downloadError}
                  onBlockHashChange={setBlockHash}
                  onDownloadPathChange={setDownloadPath}
                  onGetBlock={handleGetBlock}
                  onDownloadBlock={handleDownloadBlock}
                />
              ) : null}
            </div>

            {showsNodeContext ? (
              <SessionLogPanel
                observatory
                events={events}
                isOpen={isSessionLogOpen}
                onToggle={() => setIsSessionLogOpen((current) => !current)}
                onClear={clearEvents}
              />
            ) : null}
          </div>
        </main>
      </div>
    </div>
  );
}

function PageNavButton({
  entry,
  collapsed,
  selectedPage,
  onSelect,
}: {
  entry: (typeof appPages)[number];
  collapsed: boolean;
  selectedPage: AppPageId;
  onSelect: (pageId: AppPageId) => void;
}) {
  return (
    <SidebarNavButton
      type="button"
      active={entry.id === selectedPage}
      icon={<PixelIcon name={pageIcons[entry.id]} />}
      collapsed={collapsed}
      title={entry.title}
      tooltip={entry.title}
      onClick={() => onSelect(entry.id)}
    />
  );
}
