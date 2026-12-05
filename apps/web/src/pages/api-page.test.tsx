// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { BtcAppClient } from "@/lib/api/client";
import { getDocsUiConfig, getOpenApiDocument } from "@/lib/api/docs-http";

import { ApiPage } from "./api-page";

vi.mock("@/lib/api/docs-http", () => ({
  getDocsUiConfig: vi.fn().mockResolvedValue({
    title: "btc-network API",
    version: "0.1.0",
    description: "Generated docs",
    introduction: "Start with runs.",
    openapiUrl: "http://127.0.0.1:8080/api/openapi.json",
    openapiPath: "/api/openapi.json",
    scalarPath: "http://127.0.0.1:8080/docs",
    baseServerUrl: "http://127.0.0.1:8080",
  }),
  getOpenApiDocument: vi.fn().mockResolvedValue({
    openapi: "3.1.0",
    info: { title: "btc-network API", version: "0.1.0" },
    servers: [{ url: "http://127.0.0.1:8080" }],
    paths: {},
  }),
  getAgentsGuideMarkdown: vi.fn().mockResolvedValue("# btc-network Agent Guide\n\nUse OpenAPI."),
  getAgentsGuideUrl: vi.fn(() => "http://127.0.0.1:8080/agents.md"),
}));

vi.mock("@scalar/api-reference-react", () => ({
  ApiReferenceReact: ({
    configuration,
  }: {
    configuration: { content?: { openapi?: string; servers?: Array<{ url: string }> } };
  }) => (
    <div data-testid="scalar-api-reference">
      {configuration.content?.openapi} {configuration.content?.servers?.[0]?.url}
    </div>
  ),
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function makeClient(overrides: Partial<BtcAppClient> = {}): BtcAppClient {
  return {
    listCrawlRuns: vi.fn().mockResolvedValue([
      {
        runId: "crawl-9",
        phase: "completed",
        startedAt: "2026-03-30T12:00:00Z",
        lastCheckpointedAt: "2026-03-30T12:05:00Z",
        stopReason: "idle timeout",
        failureReason: null,
        scheduledTasks: 100,
        successfulHandshakes: 42,
        failedTasks: 58,
        uniqueNodes: 130,
        persistedObservationRows: 100,
        successPct: 42,
        scheduledPct: 76.92,
        unscheduledGap: 30,
      },
    ]),
    getCrawlRun: vi.fn().mockResolvedValue({
      run: {
        runId: "crawl-9",
        phase: "completed",
        startedAt: "2026-03-30T12:00:00Z",
        lastCheckpointedAt: "2026-03-30T12:05:00Z",
        stopReason: "idle timeout",
        failureReason: null,
        scheduledTasks: 100,
        successfulHandshakes: 42,
        failedTasks: 58,
        uniqueNodes: 130,
        persistedObservationRows: 100,
        successPct: 42,
        scheduledPct: 76.92,
        unscheduledGap: 30,
      },
      checkpoints: [],
      failureCounts: [],
      networkOutcomes: [
        {
          networkType: "ipv4",
          observations: 90,
          verifiedNodes: 42,
          failedNodes: 48,
          verifiedPct: 46.67,
        },
        {
          networkType: "torv3",
          observations: 10,
          verifiedNodes: 1,
          failedNodes: 9,
          verifiedPct: 10,
        },
      ],
    }),
    countNodesByAsn: vi.fn().mockResolvedValue([
      {
        asn: 64512,
        asnOrganization: "Example ASN",
        verifiedNodes: 18,
      },
      {
        asn: 64513,
        asnOrganization: "Second ASN",
        verifiedNodes: 12,
      },
    ]),
    listLastRunServices: vi.fn().mockResolvedValue([]),
    listLastRunProtocolVersions: vi.fn().mockResolvedValue([]),
    listLastRunUserAgents: vi.fn().mockResolvedValue([]),
    listLastRunNetworkTypes: vi.fn().mockResolvedValue([]),
    listLastRunCountries: vi.fn().mockResolvedValue([]),
    listLastRunAsns: vi.fn().mockResolvedValue([]),
    listLastRunStartHeights: vi.fn().mockResolvedValue([]),
    listLastRunAsnOrganizations: vi.fn().mockResolvedValue([]),
    listLastRunNodes: vi.fn().mockResolvedValue({ items: [], nextPageToken: null }),
    listNodeStatus: vi.fn().mockResolvedValue([]),
    handshake: vi.fn(),
    ping: vi.fn(),
    getAddr: vi.fn(),
    getLastBlockHeight: vi.fn().mockResolvedValue({
      node: "seed.bitnodes.io:8333",
      height: 892345,
      rounds: 2,
      elapsedMs: 184,
      bestBlockHash: "0000000000000000000123456789abcdef0123456789abcdef0123456789abcd",
    }),
    getBlock: vi.fn(),
    downloadBlock: vi.fn(),
    getSuggestedBlockDownloadPath: vi.fn().mockResolvedValue("downloads/block.dat"),
    getRecentEvents: vi.fn().mockResolvedValue([]),
    ...overrides,
  };
}

describe("ApiPage", () => {
  it("opens on docs first and loads the embedded reference config", async () => {
    render(<ApiPage client={makeClient()} />);

    await waitFor(() => {
      expect(getDocsUiConfig).toHaveBeenCalledTimes(1);
      expect(getOpenApiDocument).toHaveBeenCalledWith("http://127.0.0.1:8080/api/openapi.json", {
        baseServerUrl: "http://127.0.0.1:8080",
      });
    });
    expect((await screen.findByTestId("scalar-api-reference")).textContent).toContain("3.1.0");
    expect((await screen.findByTestId("scalar-api-reference")).textContent).toContain("http://127.0.0.1:8080");
    expect(screen.queryByText("Loading generated API reference.")).toBeNull();
  });

  it("renders a compact commercial overview driven by current analytics inputs", async () => {
    const client = makeClient();
    render(<ApiPage client={client} activePanel="overview" />);

    expect(screen.getByText("Commercial preview")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Launch proposal" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Built for teams" })).toBeTruthy();
    expect(screen.getByText("Treasury and custody")).toBeTruthy();
    expect(await screen.findByText(/Example ASN/i)).toBeTruthy();
    expect(screen.getByText("60.0%")).toBeTruthy();
    expect(screen.getByText("42.00%")).toBeTruthy();
    expect(screen.getByText("130")).toBeTruthy();
    expect(screen.getByText(/share of the six-ASN sample/)).toBeTruthy();
    expect(screen.getByText(/no commercial SLA is offered yet/)).toBeTruthy();
    expect(client.listCrawlRuns).toHaveBeenCalledWith(1);
    expect(client.countNodesByAsn).toHaveBeenCalledWith(6);
    expect(screen.queryByText("Example Snapshot Contract")).toBeNull();
  });

  it("renders overview and access panels outside the docs-only surface", async () => {
    render(<ApiPage client={makeClient()} activePanel="overview" />);

    expect(await screen.findByText("Built for teams")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Docs" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Overview" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Access" })).toBeTruthy();

    cleanup();
    render(<ApiPage client={makeClient()} activePanel="access" />);

    expect(await screen.findByText("Planned access")).toBeTruthy();
    expect(screen.getByText("Proposed pricing")).toBeTruthy();
    expect(screen.getByText("Project access")).toBeTruthy();
    expect(screen.getByText(/signup and billing are not available here/)).toBeTruthy();
    expect(screen.getByText("$99/mo")).toBeTruthy();
  });

  it("keeps the commercial proposal while failed metrics remain unavailable", async () => {
    const client = makeClient({
      listCrawlRuns: vi.fn().mockRejectedValue(new Error("api unavailable")),
    });

    render(<ApiPage client={client} activePanel="overview" />);

    expect((await screen.findByRole("alert")).textContent).toContain("api unavailable");
    expect(screen.getByText("Commercial preview")).toBeTruthy();
    const signals = screen.getByRole("region", { name: "Snapshot signals" });
    expect(within(signals).getAllByText("—")).toHaveLength(3);
    expect(screen.queryByText("41.65%")).toBeNull();
    expect(screen.queryByText("38.4%")).toBeNull();
    expect(screen.queryByText("24,816")).toBeNull();
  });

  it("exposes pending and empty snapshots without invented values", async () => {
    const client = makeClient({
      listCrawlRuns: vi.fn().mockReturnValue(new Promise(() => {})),
      countNodesByAsn: vi.fn().mockResolvedValue([]),
    });
    render(<ApiPage client={client} activePanel="overview" />);
    expect(screen.getByRole("status").textContent).toContain("Loading snapshot signals");
    expect(screen.getByRole("button", { name: "Refresh API metrics" }).hasAttribute("disabled")).toBe(true);
    cleanup();

    render(<ApiPage client={makeClient({ listCrawlRuns: vi.fn().mockResolvedValue([]), countNodesByAsn: vi.fn().mockResolvedValue([]) })} activePanel="overview" />);
    expect((await screen.findByText("No crawler observations available yet.")).getAttribute("role")).toBe("status");
    expect(within(screen.getByRole("region", { name: "Snapshot signals" })).getAllByText("—")).toHaveLength(3);
  });

  it("refreshes bounded metrics after a failure without resetting the selected panel", async () => {
    const client = makeClient();
    vi.mocked(client.listCrawlRuns).mockRejectedValueOnce(new Error("offline"));
    render(<ApiPage client={client} activePanel="overview" />);
    await screen.findByRole("alert");
    fireEvent.click(screen.getByRole("button", { name: "Refresh API metrics" }));
    await screen.findByText("130");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(client.listCrawlRuns).toHaveBeenCalledTimes(2);
    expect(client.countNodesByAsn).toHaveBeenCalledTimes(2);
    expect(screen.getByRole("button", { name: "Overview" }).getAttribute("aria-current")).toBe("page");
  });

  it("keeps panel selection controlled and hides duplicate navigation in the shell", async () => {
    const onPanelChange = vi.fn();
    const { rerender } = render(<ApiPage client={makeClient()} activePanel="overview" onPanelChange={onPanelChange} />);
    fireEvent.click(screen.getByRole("button", { name: "Access" }));
    expect(onPanelChange).toHaveBeenCalledWith("access");
    expect(screen.getByRole("heading", { name: "Network Risk API" })).toBeTruthy();
    rerender(<ApiPage client={makeClient()} activePanel="access" onPanelChange={onPanelChange} showPanelNav={false} />);
    expect(screen.getByRole("heading", { name: "API access" })).toBeTruthy();
    expect(screen.queryByRole("navigation", { name: "API panels" })).toBeNull();
    await waitFor(() => expect(screen.getByRole("button", { name: "Refresh API metrics" }).hasAttribute("disabled")).toBe(false));
  });

  it("announces a docs failure and allows standalone navigation to remain usable", async () => {
    vi.mocked(getDocsUiConfig).mockRejectedValueOnce(new Error("docs offline"));
    render(<ApiPage client={makeClient()} />);
    expect((await screen.findByRole("alert")).textContent).toContain("docs offline");
    expect(screen.getByRole("heading", { name: "API reference" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Overview" }));
    expect(screen.getByRole("heading", { name: "Network Risk API" })).toBeTruthy();
    await screen.findByText("130");
  });
});
