// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";

// JSDOM lacks these native methods; browser checks cover modal focus and inertness.
HTMLDialogElement.prototype.showModal = function () { this.open = true; };
HTMLDialogElement.prototype.close = function () { this.open = false; };

const { mockGetAgentsGuideMarkdown, mockGetDocsUiConfig, mockGetOpenApiDocument } = vi.hoisted(() => ({
  mockGetAgentsGuideMarkdown: vi.fn(),
  mockGetDocsUiConfig: vi.fn(),
  mockGetOpenApiDocument: vi.fn(),
}));
const mockHandshake = vi.fn();
const mockPing = vi.fn();
const mockGetAddr = vi.fn();
const mockGetLastBlockHeight = vi.fn();
const mockGetBlock = vi.fn();
const mockDownloadBlock = vi.fn();
const mockListCrawlRuns = vi.fn();
const mockGetCrawlRun = vi.fn();
const mockCountNodesByAsn = vi.fn();
const mockListLastRunServices = vi.fn();
const mockListLastRunProtocolVersions = vi.fn();
const mockListLastRunUserAgents = vi.fn();
const mockListLastRunNetworkTypes = vi.fn();
const mockListLastRunCountries = vi.fn();
const mockListLastRunAsns = vi.fn();
const mockListLastRunStartHeights = vi.fn();
const mockListLastRunAsnOrganizations = vi.fn();
const mockListLastRunNodes = vi.fn();
const mockListNodeStatus = vi.fn();
const mockGetSuggestedBlockDownloadPath = vi.fn();
const mockGetRecentEvents = vi.fn();
const originalInnerWidth = window.innerWidth;

vi.mock("./lib/api", () => ({
  getAppClient: () => ({
    listCrawlRuns: mockListCrawlRuns,
    getCrawlRun: mockGetCrawlRun,
    countNodesByAsn: mockCountNodesByAsn,
    listLastRunServices: mockListLastRunServices,
    listLastRunProtocolVersions: mockListLastRunProtocolVersions,
    listLastRunUserAgents: mockListLastRunUserAgents,
    listLastRunNetworkTypes: mockListLastRunNetworkTypes,
    listLastRunCountries: mockListLastRunCountries,
    listLastRunAsns: mockListLastRunAsns,
    listLastRunStartHeights: mockListLastRunStartHeights,
    listLastRunAsnOrganizations: mockListLastRunAsnOrganizations,
    listLastRunNodes: mockListLastRunNodes,
    listNodeStatus: mockListNodeStatus,
    handshake: mockHandshake,
    ping: mockPing,
    getAddr: mockGetAddr,
    getLastBlockHeight: mockGetLastBlockHeight,
    getBlock: mockGetBlock,
    downloadBlock: mockDownloadBlock,
    getSuggestedBlockDownloadPath: mockGetSuggestedBlockDownloadPath,
    getRecentEvents: mockGetRecentEvents,
  }),
}));

vi.mock("./lib/api/docs-http", () => ({
  getDocsUiConfig: mockGetDocsUiConfig,
  getOpenApiDocument: mockGetOpenApiDocument,
  getAgentsGuideUrl: () => "http://127.0.0.1:8080/agents.md",
  getAgentsGuideMarkdown: mockGetAgentsGuideMarkdown,
}));

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  mockHandshake.mockReset();
  mockPing.mockReset();
  mockGetAddr.mockReset();
  mockGetLastBlockHeight.mockReset();
  mockGetBlock.mockReset();
  mockDownloadBlock.mockReset();
  mockListCrawlRuns.mockReset();
  mockGetCrawlRun.mockReset();
  mockCountNodesByAsn.mockReset();
  mockListLastRunServices.mockReset();
  mockListLastRunProtocolVersions.mockReset();
  mockListLastRunUserAgents.mockReset();
  mockListLastRunNetworkTypes.mockReset();
  mockListLastRunCountries.mockReset();
  mockListLastRunAsns.mockReset();
  mockListLastRunStartHeights.mockReset();
  mockListLastRunAsnOrganizations.mockReset();
  mockListLastRunNodes.mockReset();
  mockListNodeStatus.mockReset();
  mockGetSuggestedBlockDownloadPath.mockReset();
  mockGetRecentEvents.mockReset();
  mockGetDocsUiConfig.mockReset();
  mockGetOpenApiDocument.mockReset();
  mockGetAgentsGuideMarkdown.mockReset();
  mockListCrawlRuns.mockResolvedValue([]);
  mockGetCrawlRun.mockResolvedValue({
    run: {
      runId: "crawl-1",
      phase: "completed",
      startedAt: "2026-03-30T12:00:00Z",
      lastCheckpointedAt: "2026-03-30T12:10:00Z",
      stopReason: "idle timeout",
      failureReason: null,
      scheduledTasks: 100,
      successfulHandshakes: 25,
      failedTasks: 75,
      uniqueNodes: 120,
      persistedObservationRows: 100,
      successPct: 25,
      scheduledPct: 83.33,
      unscheduledGap: 20,
    },
    checkpoints: [],
    failureCounts: [],
    networkOutcomes: [],
  });
  mockCountNodesByAsn.mockResolvedValue([]);
  mockListLastRunServices.mockResolvedValue([]);
  mockListLastRunProtocolVersions.mockResolvedValue([]);
  mockListLastRunUserAgents.mockResolvedValue([]);
  mockListLastRunNetworkTypes.mockResolvedValue([]);
  mockListLastRunCountries.mockResolvedValue([]);
  mockListLastRunAsns.mockResolvedValue([]);
  mockListLastRunStartHeights.mockResolvedValue([]);
  mockListLastRunAsnOrganizations.mockResolvedValue([]);
  mockListLastRunNodes.mockResolvedValue({ items: [], nextPageToken: null });
  mockListNodeStatus.mockResolvedValue([]);
  mockGetSuggestedBlockDownloadPath.mockResolvedValue(
    "downloads/blk-00000000-8ce26f.dat",
  );
  mockGetDocsUiConfig.mockResolvedValue({
    title: "btc-network API",
    version: "0.1.0",
    description: "Generated docs",
    introduction: "Start with runs.",
    openapiUrl: "http://127.0.0.1:8080/api/openapi.json",
    openapiPath: "/api/openapi.json",
    scalarPath: "http://127.0.0.1:8080/docs",
    baseServerUrl: "http://127.0.0.1:8080",
  });
  mockGetOpenApiDocument.mockResolvedValue({
    openapi: "3.1.0",
    info: { title: "btc-network API", version: "0.1.0" },
    paths: {},
  });
  mockGetAgentsGuideMarkdown.mockResolvedValue("# btc-network Agent Guide\n\nUse OpenAPI.");
});

beforeEach(() => {
  window.history.replaceState({}, "", "/");
  window.localStorage.clear();
  Object.defineProperty(window, "innerWidth", {
    configurable: true,
    writable: true,
    value: originalInnerWidth,
  });
  mockGetSuggestedBlockDownloadPath.mockResolvedValue(
    "downloads/blk-00000000-8ce26f.dat",
  );
  mockListCrawlRuns.mockResolvedValue([]);
  mockGetCrawlRun.mockResolvedValue({
    run: {
      runId: "crawl-1",
      phase: "completed",
      startedAt: "2026-03-30T12:00:00Z",
      lastCheckpointedAt: "2026-03-30T12:10:00Z",
      stopReason: "idle timeout",
      failureReason: null,
      scheduledTasks: 100,
      successfulHandshakes: 25,
      failedTasks: 75,
      uniqueNodes: 120,
      persistedObservationRows: 100,
      successPct: 25,
      scheduledPct: 83.33,
      unscheduledGap: 20,
    },
    checkpoints: [],
    failureCounts: [],
    networkOutcomes: [],
  });
  mockCountNodesByAsn.mockResolvedValue([]);
  mockListLastRunServices.mockResolvedValue([]);
  mockListLastRunProtocolVersions.mockResolvedValue([]);
  mockListLastRunUserAgents.mockResolvedValue([]);
  mockListLastRunNetworkTypes.mockResolvedValue([]);
  mockListLastRunCountries.mockResolvedValue([]);
  mockListLastRunAsns.mockResolvedValue([]);
  mockListLastRunStartHeights.mockResolvedValue([]);
  mockListLastRunAsnOrganizations.mockResolvedValue([]);
  mockListLastRunNodes.mockResolvedValue({ items: [], nextPageToken: null });
  mockListNodeStatus.mockResolvedValue([]);
  mockGetDocsUiConfig.mockResolvedValue({
    title: "btc-network API",
    version: "0.1.0",
    description: "Generated docs",
    introduction: "Start with runs.",
    openapiUrl: "http://127.0.0.1:8080/api/openapi.json",
    openapiPath: "/api/openapi.json",
    scalarPath: "http://127.0.0.1:8080/docs",
    baseServerUrl: "http://127.0.0.1:8080",
  });
  mockGetOpenApiDocument.mockResolvedValue({
    openapi: "3.1.0",
    info: { title: "btc-network API", version: "0.1.0" },
    paths: {},
  });
  mockGetAgentsGuideMarkdown.mockResolvedValue("# btc-network Agent Guide\n\nUse OpenAPI.");
});

function setViewportWidth(width: number) {
  Object.defineProperty(window, "innerWidth", {
    configurable: true,
    writable: true,
    value: width,
  });
}

function mockCrawlerPreviewRun() {
  mockListCrawlRuns.mockResolvedValue([
    {
      runId: "crawl-2",
      phase: "completed",
      startedAt: "2026-03-30T12:00:00Z",
      lastCheckpointedAt: "2026-03-30T12:10:00Z",
      stopReason: "idle timeout",
      failureReason: null,
      scheduledTasks: 120,
      successfulHandshakes: 40,
      failedTasks: 80,
      uniqueNodes: 150,
      persistedObservationRows: 120,
      successPct: 33.33,
      scheduledPct: 80,
      unscheduledGap: 30,
    },
  ]);
  mockGetCrawlRun.mockResolvedValue({
    run: {
      runId: "crawl-2",
      phase: "completed",
      startedAt: "2026-03-30T12:00:00Z",
      lastCheckpointedAt: "2026-03-30T12:10:00Z",
      stopReason: "idle timeout",
      failureReason: null,
      scheduledTasks: 120,
      successfulHandshakes: 40,
      failedTasks: 80,
      uniqueNodes: 150,
      persistedObservationRows: 120,
      successPct: 33.33,
      scheduledPct: 80,
      unscheduledGap: 30,
    },
    checkpoints: [
      {
        phase: "completed",
        checkpointedAt: "2026-03-30T12:10:00Z",
        checkpointSequence: 4,
        stopReason: "idle timeout",
        failureReason: null,
        frontierSize: 0,
        inFlightWork: 0,
        scheduledTasks: 120,
        successfulHandshakes: 40,
        failedTasks: 80,
        uniqueNodes: 150,
        persistedObservationRows: 120,
        writerBacklog: 0,
      },
    ],
    failureCounts: [],
    networkOutcomes: [],
  });
  mockListLastRunCountries.mockImplementation((_limit, options) => {
    if (options?.phase === "any") {
      return Promise.resolve([
        { country: "US", nodeCount: 24 },
        { country: "DE", nodeCount: 16 },
      ]);
    }

    return Promise.resolve([]);
  });
}

describe("App sidebar shell", () => {
  it("renders collapsed by default", () => {
    render(<App />);

    expect(screen.queryByText("Menu")).toBeNull();
    expect(screen.getByRole("button", { name: "Expand sidebar" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Network Analytics" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Network Analytics" })).toBeTruthy();
    expect(screen.getByRole("navigation", { name: "Network Analytics Views" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Risk" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Top ASNs" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Verification" })).toBeNull();
    expect(screen.queryByText("Session Log")).toBeNull();
    expect(screen.queryByText(/Frontend loaded\./)).toBeNull();
  });

  it("expands the sidebar when the trigger is clicked", () => {
    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Expand sidebar" }));

    expect(screen.getByText("Menu")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Collapse sidebar" })).toBeTruthy();
  });

  it("expands the desktop shell width when the sidebar is opened", () => {
    const { container } = render(<App />);

    const shell = container.firstElementChild?.firstElementChild;
    expect(shell?.className).toContain("md:grid-cols-[72px_minmax(0,1fr)]");

    fireEvent.click(screen.getByRole("button", { name: "Expand sidebar" }));

    expect(shell?.className).toContain("md:grid-cols-[252px_minmax(0,1fr)]");
  });

  it("opens and closes the mobile navigation drawer", () => {
    setViewportWidth(390);
    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Open navigation" }));

    expect(screen.getByText("Menu")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Close navigation overlay" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Close navigation overlay" }));

    expect(screen.queryByText("Menu")).toBeNull();
    expect(screen.queryByRole("button", { name: "Close navigation overlay" })).toBeNull();
  });

  it("closes the mobile drawer after selecting a page", () => {
    setViewportWidth(390);
    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Open navigation" }));
    fireEvent.click(screen.getByRole("button", { name: "Chain Height" }));

    expect(screen.getByRole("heading", { name: "Chain Height" })).toBeTruthy();
    expect(screen.queryByText("Menu")).toBeNull();
    expect(screen.queryByRole("button", { name: "Close navigation overlay" })).toBeNull();
  });

  it("keeps separate trigger semantics for mobile and desktop navigation controls", () => {
    render(<App />);

    expect(screen.getByRole("button", { name: "Expand sidebar" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Open navigation" })).toBeTruthy();
  });

  it("promotes risk to a primary sidebar page", async () => {
    const scrollIntoView = vi.fn();
    window.HTMLElement.prototype.scrollIntoView = scrollIntoView;
    mockCrawlerPreviewRun();

    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Risk" }));

    expect(screen.getByRole("heading", { name: "Risk" })).toBeTruthy();
    expect(screen.getByTestId("page-subview-label").textContent).toBe("Risk Library");
    expect(await screen.findByRole("heading", { name: "Risk Library" })).toBeTruthy();
    const topicFilter = screen.getByRole("textbox", { name: "Filter risk topics" });
    expect(screen.getAllByRole("textbox", { name: "Filter risk topics" })).toHaveLength(1);
    expect(screen.getByText("Identity Concentration Signals")).toBeTruthy();
    expect(screen.queryByText("No verdict claims")).toBeNull();
    expect(document.body.textContent).not.toMatch(/\b(attack|attacker|malicious)\b/i);
    expect(document.body.textContent).not.toMatch(/shared control|controlled by one entity/i);
    expect(screen.queryByRole("button", { name: "Show latest snapshot preview" })).toBeNull();

    fireEvent.change(topicFilter, { target: { value: "confidence" } });

    expect(screen.queryByText("Identity Concentration Signals")).toBeNull();
    expect(screen.getByText("Observation Confidence")).toBeTruthy();

    fireEvent.change(topicFilter, { target: { value: "" } });

    fireEvent.click(screen.getByRole("button", { name: "Open Identity Concentration Signals" }));
    fireEvent.click(screen.getByRole("combobox", { name: "Article section" }));
    fireEvent.click(screen.getByRole("option", { name: "Overview" }));

    expect(window.location.pathname).toBe("/");
    expect(window.location.hash).toBe("");
    expect(screen.getByTestId("page-subview-label").textContent).toBe("Risk Library");
    expect(screen.getByRole("heading", { name: "Risk" })).toBeTruthy();
    expect(scrollIntoView).toHaveBeenCalledWith({ behavior: "smooth", block: "start" });
  });

  it("renders the commercial API page from the analytics navigation", async () => {
    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "API" }));

    await waitFor(() => {
      expect(mockGetDocsUiConfig).toHaveBeenCalledTimes(1);
      expect(mockGetOpenApiDocument).toHaveBeenCalledWith("http://127.0.0.1:8080/api/openapi.json", {
        baseServerUrl: "http://127.0.0.1:8080",
      });
    });
    expect(screen.getByRole("navigation", { name: "API Views" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Overview" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Access" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Docs" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Agent Guide" })).toBeTruthy();
  });

  it("opens the agent guide page from the analytics navigation", async () => {
    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "API" }));
    fireEvent.click(screen.getByRole("button", { name: "Agent Guide" }));

    expect(screen.getByTestId("page-subview-label").textContent).toBe("Agent Guide");
    expect(screen.queryByRole("heading", { name: "agents.md" })).toBeNull();
    expect(await screen.findByText(/Use OpenAPI/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy markdown" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Raw" }).getAttribute("href")).toBe(
      "http://127.0.0.1:8080/agents.md",
    );
    expect(window.location.pathname).toBe("/");
  });

  it("opens status from the analytics navigation", async () => {
    mockListNodeStatus.mockResolvedValue([
      {
        endpoint: "seed.bitcoin.sipa.be:8333",
        label: "Sipa DNS Seed",
        description: "Long-running Bitcoin Core mainnet DNS seed.",
        status: "healthy",
        checkedAt: new Date().toISOString(),
        message: "Handshake succeeded.",
        history: [{ status: "healthy", checkedAt: new Date().toISOString() }],
      },
    ]);

    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Status" }));

    expect(await screen.findByText("Endpoint")).toBeTruthy();
    expect(window.location.pathname).toBe("/");
    expect(screen.getByTestId("page-subview-label").textContent).toBe("Status");
    expect(await screen.findByText("Sipa DNS Seed")).toBeTruthy();
  });

  it("opens status directly from /status", async () => {
    window.history.replaceState({}, "", "/status");

    render(<App />);

    expect(await screen.findByText("No node status rows are available yet.")).toBeTruthy();
    expect(mockListNodeStatus).toHaveBeenCalled();
  });

  it("starts root loads on the analytics overview even when navigation storage points at status", async () => {
    window.localStorage.setItem(
      "btc-network:app-nav:v1",
      JSON.stringify({
        selectedPage: "network-analytics",
        crawlerRunsPanel: "overview",
        networkAnalyticsPanel: "status",
        apiPanel: "docs",
      }),
    );

    render(<App />);

    expect(screen.getByTestId("page-subview-label").textContent).toBe("Overview");
    expect(await screen.findByRole("heading", { name: "Network Analytics" })).toBeTruthy();
    await waitFor(() => {
      expect(screen.getByText("Network Analytics Snapshot")).toBeTruthy();
    });
    expect(screen.queryByText("No node status rows are available yet.")).toBeNull();
  });

  it("shows the default Buy Me a Coffee link in the sidebar footer", () => {
    render(<App />);

    const supportLink = screen.getByRole("link", { name: "Buy Me a Coffee" });
    expect(supportLink.getAttribute("href")).toBe("https://buymeacoffee.com/chseki");
  });

  it("suppresses sidebar horizontal hover overflow without changing nav hover styles", () => {
    render(<App />);

    const networkNav = screen.getByRole("navigation", { name: "Network analytics" });
    const sidebarScroller = networkNav.closest(".sidebar-scrollbar");

    expect(sidebarScroller).toBeTruthy();
    expect(sidebarScroller?.className).toContain("overflow-x-visible");
  });

  it("opens and closes the header crawl preview from the pulse in the header rail", async () => {
    mockCrawlerPreviewRun();

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Show latest snapshot preview" })).toHaveProperty(
        "disabled",
        false,
      );
    });

    fireEvent.click(screen.getByRole("button", { name: "Show latest snapshot preview" }));
    expect(await screen.findByText("Checkpoint replay")).toBeTruthy();
    expect(mockListLastRunCountries).toHaveBeenCalledWith(32, { phase: "any" });
    expect((await screen.findAllByText("US")).length).toBeGreaterThan(0);
    expect(screen.queryByText("Seattle")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Close latest snapshot preview" }));
    await waitFor(() => {
      expect(screen.queryByText("Checkpoint replay")).toBeNull();
    });
  });

  it("dismisses native cancellation, restores scrolling and reopens without refetching", async () => {
    mockCrawlerPreviewRun();
    mockListLastRunCountries.mockResolvedValue([]);
    render(<App />);
    const trigger = screen.getByRole("button", { name: "Show latest snapshot preview" });
    await waitFor(() => expect(trigger).toHaveProperty("disabled", false));
    const runReads = mockListCrawlRuns.mock.calls.length;
    const countryReads = mockListLastRunCountries.mock.calls.length;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "scroll";
    try {
      fireEvent.click(trigger);
      const dialog = screen.getByRole("dialog", { name: "Latest Snapshot" });
      expect(document.body.style.overflow).toBe("hidden");
      expect(screen.getByText("Checkpoint replay of the latest crawl. This is not a live peer feed.")).toBeTruthy();
      expect(screen.getByText("No country aggregates available for this snapshot.")).toBeTruthy();
      const cancel = new Event("cancel", { cancelable: true });
      fireEvent(dialog, cancel);
      expect(cancel.defaultPrevented).toBe(true);
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(document.body.style.overflow).toBe("scroll");
      expect(screen.queryByText("Checkpoint replay")).toBeNull();
      fireEvent.click(trigger);
      expect(screen.getByRole("dialog", { name: "Latest Snapshot" })).toBeTruthy();
      expect(mockListCrawlRuns).toHaveBeenCalledTimes(runReads);
      expect(mockListLastRunCountries).toHaveBeenCalledTimes(countryReads);
      fireEvent.click(screen.getByRole("button", { name: "Close latest snapshot preview" }));
      expect(document.body.style.overflow).toBe("scroll");
    } finally {
      document.body.style.overflow = previousOverflow;
    }
  });

  it("persists the crawl pulse cycle anchor in local storage", async () => {
    mockCrawlerPreviewRun();

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Show latest snapshot preview" })).toHaveProperty(
        "disabled",
        false,
      );
    });

    await waitFor(() => {
      const storedValue = window.localStorage.getItem(
        "btc-network:crawler-signal-cycle:v2:crawl-2",
      );
      expect(storedValue).toBeTruthy();
      const parsed = JSON.parse(storedValue ?? "{}") as {
        cycleAnchorMs?: number;
        lastSeenAtMs?: number;
      };
      expect(parsed.cycleAnchorMs ?? 0).toBeGreaterThan(0);
      expect(parsed.lastSeenAtMs ?? 0).toBeGreaterThan(0);
    });
  });

  it("opens the network analytics page when the header crawl preview is clicked", async () => {
    mockCrawlerPreviewRun();

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Show latest snapshot preview" })).toHaveProperty(
        "disabled",
        false,
      );
    });

    fireEvent.click(screen.getByRole("button", { name: "Show latest snapshot preview" }));
    fireEvent.click(await screen.findByRole("button", { name: "Open network analytics from snapshot" }));

    expect(await screen.findByRole("heading", { name: "Network Analytics" })).toBeTruthy();
    await waitFor(() => {
      expect(screen.getByText("Network Analytics Snapshot")).toBeTruthy();
    });
  });

  it("returns root remounts to the analytics overview", async () => {
    mockCrawlerPreviewRun();
    const firstRender = render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Crawler Runs" }));
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Crawler Runs" })).toBeTruthy();
    });

    await waitFor(() => expect(screen.getByRole("combobox", { name: "Run detail view" })).toHaveProperty("disabled", false));
    fireEvent.click(screen.getByRole("combobox", { name: "Run detail view" }));
    fireEvent.click(screen.getByRole("option", { name: "Checkpoints" }));
    expect(screen.getByTestId("page-subview-label").textContent).toBe("Crawler Runs");

    firstRender.unmount();
    render(<App />);

    expect(await screen.findByRole("heading", { name: "Network Analytics" })).toBeTruthy();
    expect(screen.getByTestId("page-subview-label").textContent).toBe("Overview");
  });

  it("keeps crawler runs focused on inspection while the snapshot stays in the header preview", async () => {
    mockCrawlerPreviewRun();

    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Crawler Runs" }));

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Crawler Runs" })).toBeTruthy();
    });
    expect(screen.queryByText("Checkpoint replay")).toBeNull();
    expect(screen.queryByRole("button", { name: "Open Latest Snapshot" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Hide Latest Snapshot" })).toBeNull();
  });

  it("shows page-specific sub-navigation for analytics pages", () => {
    render(<App />);

    expect(screen.getByRole("button", { name: "Overview" }).getAttribute("aria-current")).toBe("page");
    expect(screen.getAllByRole("button", { name: "Network Analytics" })).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Risk" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Status" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Crawler Runs" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Top ASNs" })).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Crawler Runs" }));

    expect(screen.getByRole("button", { name: "Crawler Runs" }).getAttribute("aria-current")).toBe("page");
    expect(screen.getByRole("button", { name: "Overview" }).hasAttribute("aria-current")).toBe(false);
    expect(screen.getByRole("navigation", { name: "Network Analytics Views" })).toBeTruthy();
    expect(screen.getByTestId("page-subview-label").textContent).toBe("Crawler Runs");

    fireEvent.click(screen.getByRole("button", { name: "API" }));

    expect(screen.getByRole("button", { name: "Access" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Docs" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Docs" }).getAttribute("aria-current")).toBe("page");
  });

  it("updates the header eyebrow when the analytics sub-navigation changes", () => {
    render(<App />);

    expect(screen.getByTestId("page-subview-label").textContent).toBe("Overview");

    fireEvent.click(screen.getByRole("button", { name: "Crawler Runs" }));
    expect(screen.getByTestId("page-subview-label").textContent).toBe("Crawler Runs");

    fireEvent.click(screen.getByRole("button", { name: "Risk" }));
    expect(screen.getByTestId("page-subview-label").textContent).toBe("Risk Library");
  });

  it("requests the last block height from the headers page", async () => {
    mockGetLastBlockHeight.mockImplementation(async (_node, onProgress) => {
      onProgress?.({
        operationId: "test-op",
        node: "seed.bitnodes.io:8333",
        phase: "requesting_headers",
        roundsCompleted: 470,
        headersSeen: 938408,
        lastBatchCount: 408,
        bestBlockHash: "00000000000000000000772e80a1e5c0df1bc935b5f5c2cad5533234e068afde",
        elapsedMs: 545450,
      });

      return {
        node: "seed.bitnodes.io:8333",
        height: 938408,
        rounds: 470,
        elapsedMs: 545450,
        bestBlockHash: "00000000000000000000772e80a1e5c0df1bc935b5f5c2cad5533234e068afde",
      };
    });

    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Chain Height" }));
    fireEvent.click(screen.getByRole("button", { name: /Fetch Last Block Height/i }));

    expect(mockGetLastBlockHeight).toHaveBeenCalledWith(
      "seed.bitnodes.io:8333",
      expect.any(Function),
    );
    expect(await screen.findByRole("heading", { name: "Chain Height" })).toBeTruthy();
    expect(await screen.findByText("Height")).toBeTruthy();
    expect(await screen.findByText("Best block hash")).toBeTruthy();
    expect(await screen.findByText("Rounds")).toBeTruthy();
  });

  it("retains the previous chain-height result after failure and clears the error on retry", async () => {
    const snapshot = { node: "seed.bitnodes.io:8333", height: 938408, rounds: 470, elapsedMs: 545450, bestBlockHash: "0".repeat(64) };
    mockGetLastBlockHeight.mockResolvedValueOnce(snapshot).mockRejectedValueOnce(new Error("peer unavailable")).mockResolvedValueOnce({ ...snapshot, height: 938409 });
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Chain Height" }));
    fireEvent.click(screen.getByRole("button", { name: "Fetch Last Block Height" }));
    await screen.findByText("938408");
    fireEvent.click(screen.getByRole("button", { name: "Fetch Last Block Height" }));
    expect((await screen.findByRole("alert")).textContent).toContain("peer unavailable");
    expect(screen.getByText("938408")).toBeTruthy();
    expect(screen.getByText(/Previous snapshot/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Fetch Last Block Height" }));
    await screen.findByText("938409");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(mockGetLastBlockHeight).toHaveBeenLastCalledWith("seed.bitnodes.io:8333", expect.any(Function));
  });

  it("fetches peer addresses from the peer tools page", async () => {
    mockGetAddr.mockResolvedValue({
      node: "seed.bitnodes.io:8333",
      addresses: [
        { address: "127.0.0.1", port: 8333, network: "ipv4" },
        { address: "::1", port: 8333, network: "ipv6" },
      ],
    });

    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Peer Tools" }));
    fireEvent.click(screen.getByRole("button", { name: /Fetch Peer Addresses/i }));

    expect(mockGetAddr).toHaveBeenCalledWith("seed.bitnodes.io:8333");
    expect(await screen.findByText("127.0.0.1")).toBeTruthy();
    expect(await screen.findByText("::1")).toBeTruthy();
  });

  it("fetches a block summary from the blocks page", async () => {
    mockGetBlock.mockResolvedValue({
      hash: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
      txCount: 1,
      serializedSize: 285,
      coinbaseTxDetected: true,
    });

    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Block Explorer" }));
    fireEvent.click(screen.getByRole("button", { name: /Fetch Block/i }));

    expect(mockGetBlock).toHaveBeenCalledWith(
      "seed.bitnodes.io:8333",
      "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    );
    expect(await screen.findByText("Serialized size")).toBeTruthy();
    expect(await screen.findByText("285")).toBeTruthy();
  });

  it("downloads a block from the blocks page", async () => {
    mockDownloadBlock.mockResolvedValue({
      hash: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
      outputPath: "blk-00000000-8ce26f.dat",
      rawBytes: 285,
    });

    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Block Explorer" }));
    await screen.findByDisplayValue("downloads/blk-00000000-8ce26f.dat");
    fireEvent.click(screen.getByRole("button", { name: /Download Block to Host Path/i }));

    expect(mockDownloadBlock).toHaveBeenCalledWith({
      node: "seed.bitnodes.io:8333",
      hash: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
      outputPath: "downloads/blk-00000000-8ce26f.dat",
    });
    expect(await screen.findByText("blk-00000000-8ce26f.dat")).toBeTruthy();
  });

  it("keeps block errors independent and clears only the retried action", async () => {
    mockGetBlock.mockRejectedValueOnce(new Error("peer disconnected")).mockResolvedValueOnce({
      hash: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f", txCount: 1, serializedSize: 285, coinbaseTxDetected: true,
    });
    mockDownloadBlock.mockRejectedValueOnce(new Error("path is not writable")).mockResolvedValueOnce({
      hash: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f", outputPath: "downloads/retry.dat", rawBytes: 285,
    });
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Block Explorer" }));
    fireEvent.click(screen.getByRole("button", { name: "Fetch Block" }));
    expect(await screen.findByRole("alert")).toHaveProperty("textContent", "Block fetch failed: peer disconnected");
    fireEvent.click(screen.getByRole("button", { name: "Download Block to Host Path" }));
    await waitFor(() => expect(screen.getAllByRole("alert")).toHaveLength(2));
    fireEvent.click(screen.getByRole("button", { name: "Fetch Block" }));
    expect(await screen.findByText("Serialized size")).toBeTruthy();
    expect(screen.getByRole("alert")).toHaveProperty("textContent", "Block download failed: path is not writable");
    fireEvent.click(screen.getByRole("button", { name: "Download Block to Host Path" }));
    expect(await screen.findByText("downloads/retry.dat")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("logs human-readable services after a successful handshake", async () => {
    mockHandshake.mockResolvedValue({
      node: "seed.bitnodes.io:8333",
      protocolVersion: 70016,
      services: "0x0000000000000409",
      serviceNames: ["NODE_NETWORK", "NODE_WITNESS", "NODE_NETWORK_LIMITED"],
      userAgent: "/Satoshi:28.0.0/",
      startHeight: 938408,
      relay: true,
    });

    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Connection" }));
    fireEvent.click(screen.getByRole("button", { name: "Run Handshake" }));
    fireEvent.click(screen.getByRole("button", { name: "Session log" }));

    expect(
      await screen.findAllByText(
        /Handshake complete\. Services: NODE_NETWORK, NODE_WITNESS, NODE_NETWORK_LIMITED\./,
      ),
    ).toHaveLength(2);
  });

  it("shows handshake failures inline and clears them after a successful retry", async () => {
    mockHandshake.mockRejectedValueOnce(new Error("peer unavailable")).mockResolvedValueOnce({
      node: "[2001:db8::1]:8333",
      protocolVersion: 70016,
      services: "0x0000000000000009",
      serviceNames: ["NODE_NETWORK", "NODE_WITNESS"],
      userAgent: "/Satoshi:28.0.0/",
      startHeight: 938408,
      relay: true,
    });
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Connection" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Peer address" }), { target: { value: "[2001:db8::1]:8333" } });
    fireEvent.click(screen.getByRole("button", { name: "Run Handshake" }));
    expect((await screen.findByRole("alert")).textContent).toContain("peer unavailable");
    fireEvent.click(screen.getByRole("button", { name: "Run Handshake" }));
    await screen.findByText("70016");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(mockHandshake).toHaveBeenCalledTimes(2);
    expect(mockHandshake).toHaveBeenLastCalledWith({ node: "[2001:db8::1]:8333" });
  });

  it("refreshes the suggested host download path when the block hash changes", async () => {
    mockGetSuggestedBlockDownloadPath
      .mockResolvedValueOnce("downloads/blk-00000000-8ce26f.dat")
      .mockResolvedValueOnce("downloads/blk-ffffffff-abcdef.dat");

    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Block Explorer" }));
    const blockHashInput = await screen.findByRole("textbox", { name: "Block hash" });
    fireEvent.change(blockHashInput, {
      target: {
        value: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffabcdef",
      },
    });

    expect(
      await screen.findByDisplayValue("downloads/blk-ffffffff-abcdef.dat"),
    ).toBeTruthy();
  });

  it("shows the session log on non-connection pages and can expand it", () => {
    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Peer Tools" }));
    fireEvent.click(screen.getByRole("button", { name: "Session log" }));

    expect(
      screen.getAllByText(/Frontend loaded\. Desktop mode exposes real handshake/),
    ).toHaveLength(2);
  });

  it("keeps peer-tool failures independent and clears each error on retry", async () => {
    mockPing.mockRejectedValueOnce(new Error("ping timed out")).mockResolvedValueOnce({ node: "seed.bitnodes.io:8333", nonce: "0x1234", echoedNonce: "0x1234" });
    mockGetAddr.mockRejectedValueOnce(new Error("address request failed")).mockResolvedValueOnce({ node: "seed.bitnodes.io:8333", addresses: [{ address: "192.0.2.1", network: "ipv4", port: 8333 }] });
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Peer Tools" }));
    fireEvent.click(screen.getByRole("button", { name: "Ping seed.bitnodes.io:8333" }));
    await screen.findAllByText("Ping failed: ping timed out");
    fireEvent.click(screen.getByRole("button", { name: "Fetch Peer Addresses seed.bitnodes.io:8333" }));
    await screen.findAllByText("Peer address fetch failed: address request failed");
    expect(screen.getAllByRole("alert")).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: "Ping seed.bitnodes.io:8333" }));
    await screen.findAllByText("0x1234");
    expect(screen.getAllByRole("alert")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Fetch Peer Addresses seed.bitnodes.io:8333" }));
    await screen.findByText("192.0.2.1");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(mockPing).toHaveBeenLastCalledWith("seed.bitnodes.io:8333");
    expect(mockGetAddr).toHaveBeenLastCalledWith("seed.bitnodes.io:8333");
  });

  it("clears the session log from the global panel", () => {
    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: "Connection" }));
    fireEvent.click(screen.getByRole("button", { name: "Session log" }));
    fireEvent.click(screen.getByRole("button", { name: "Clear session log" }));

    expect(screen.getByText("No events captured for this session yet.")).toBeTruthy();
  });
});
