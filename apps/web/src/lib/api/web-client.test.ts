import { afterEach, describe, expect, it, vi } from "vitest";

import { webClient } from "./web-client";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("webClient", () => {
  it("loads crawler runs through the shared HTTP analytics helper", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        runs: [
          {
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
        ],
      }),
    });
    vi.stubGlobal("fetch", fetchMock);

    const runs = await webClient.listCrawlRuns();

    expect(runs[0]?.runId).toBe("crawl-1");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("serves analytics from the embedded demo dataset when demo mode is enabled", async () => {
    vi.stubEnv("VITE_DEMO_MODE", "true");
    const fetchMock = vi.fn().mockRejectedValue(new Error("fetch should not run in demo mode"));
    vi.stubGlobal("fetch", fetchMock);

    const [runs, detail, asnRows, networkTypes, lastRunNodes] = await Promise.all([
      webClient.listCrawlRuns(2),
      webClient.getCrawlRun("crawl-demo-2026-03-31-1800"),
      webClient.countNodesByAsn(3),
      webClient.listLastRunNetworkTypes(3),
      webClient.listLastRunNodes(2),
    ]);

    expect(runs).toHaveLength(2);
    expect(runs[0]?.runId).toBe("crawl-demo-2026-03-31-1800");
    expect(detail.run.runId).toBe("crawl-demo-2026-03-31-1800");
    expect(detail.networkOutcomes.length).toBeGreaterThan(0);
    expect(asnRows).toHaveLength(3);
    expect(networkTypes[0]?.networkType).toBe("ipv4");
    expect(lastRunNodes.items).toHaveLength(2);
    expect(lastRunNodes.items[0]?.protocolVersion).toBeGreaterThan(0);
    expect(lastRunNodes.nextPageToken).not.toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("keeps the deterministic mock handshake pending for five seconds", async () => {
    vi.useFakeTimers();
    const pending = webClient.handshake({ node: "seed.bitnodes.io:8333" });
    const resolved = vi.fn();
    void pending.then(resolved);
    await vi.advanceTimersByTimeAsync(4999);
    expect(resolved).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    const result = await pending;

    expect(result.node).toBe("seed.bitnodes.io:8333");
    expect(result.protocolVersion).toBe(70016);
    expect(result.serviceNames.length).toBeGreaterThan(0);
    expect(result.userAgent).toMatch(/^\/btc-network:web-mock-/);
    expect(result.startHeight).toBeGreaterThan(0);
  });

  it("returns deterministic mock peer addresses", async () => {
    vi.useFakeTimers();
    const pending = webClient.getAddr("seed.bitnodes.io:8333");
    await vi.runAllTimersAsync();
    const result = await pending;

    expect(result.node).toBe("seed.bitnodes.io:8333");
    expect(result.addresses).toHaveLength(50);
    expect(new Set(result.addresses.map(entry => `${entry.network}:${entry.address}:${entry.port}`)).size).toBe(50);
    expect(result.addresses[0]?.network).toBe("ipv4");
    expect(result.addresses[1]?.network).toBe("ipv6");
    expect(result.addresses[2]?.network).toBe("torv3");
    for (const entry of result.addresses.filter(entry => entry.network === "ipv4")) {
      expect(entry.address.split(".").every(part => /^\d+$/.test(part) && Number(part) <= 255)).toBe(true);
    }
  });

  it.each(["ping", "getAddr"] as const)("keeps the mock %s request pending for five seconds", async (operation) => {
    vi.useFakeTimers();
    const pending = webClient[operation]("seed.bitnodes.io:8333");
    const resolved = vi.fn();
    void pending.then(resolved);
    await vi.advanceTimersByTimeAsync(4999);
    expect(resolved).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect((await pending).node).toBe("seed.bitnodes.io:8333");
    expect(resolved).toHaveBeenCalledTimes(1);
  });

  it("emits a realistic progress lifecycle for last block height", async () => {
    vi.useFakeTimers();
    const onProgress = vi.fn();
    const pending = webClient.getLastBlockHeight("seed.bitnodes.io:8333", onProgress);
    await vi.advanceTimersByTimeAsync(1000);
    expect(onProgress.mock.calls.at(-1)?.[0].phase).toBe("handshaking");
    await vi.advanceTimersByTimeAsync(1000);
    expect(onProgress.mock.calls.at(-1)?.[0].phase).toBe("requesting_headers");
    await vi.advanceTimersByTimeAsync(2999);
    expect(onProgress).toHaveBeenCalledTimes(3);
    await vi.advanceTimersByTimeAsync(1);
    const result = await pending;

    expect(result.height).toBeGreaterThan(0);
    expect(result.bestBlockHash).toMatch(/^[0-9a-f]{64}$/);
    expect(result.rounds).toBeGreaterThan(0);
    expect(onProgress).toHaveBeenCalledTimes(4);
    expect(onProgress.mock.calls[0]?.[0].phase).toBe("connecting");
    expect(onProgress.mock.calls[1]?.[0].phase).toBe("handshaking");
    expect(onProgress.mock.calls[2]?.[0].phase).toBe("requesting_headers");
    expect(onProgress.mock.calls[3]?.[0].phase).toBe("completed");
    expect(onProgress.mock.calls[3]?.[0].bestBlockHash).toBe(result.bestBlockHash);
  });

  it("returns a deterministic block summary for the requested hash", async () => {
    vi.useFakeTimers();
    const hash =
      "00000000000000000000772e80a1e5c0df1bc935b5f5c2cad5533234e068afde";
    const pending = webClient.getBlock("seed.bitnodes.io:8333", hash);
    await vi.runAllTimersAsync();
    const result = await pending;

    expect(result.hash).toBe(hash);
    expect(result.txCount).toBeGreaterThan(0);
    expect(result.serializedSize).toBeGreaterThan(284);
    expect(result.coinbaseTxDetected).toBe(true);
  });

  it("derives the default output filename for block downloads", async () => {
    vi.useFakeTimers();
    const hash =
      "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
    const pending = webClient.downloadBlock({ node: "node", hash });
    await vi.runAllTimersAsync();
    const result = await pending;

    expect(result.outputPath).toBe("downloads/blk-00000000-8ce26f.dat");
    expect(result.rawBytes).toBeGreaterThan(284);
  });

  it("keeps both block mocks pending for five seconds and preserves custom paths", async () => {
    vi.useFakeTimers();
    const hash = "a".repeat(64);
    const outputPath = "/tmp/research blocks/custom.dat";
    const settled = vi.fn();
    const lookup = webClient.getBlock("node", hash).then(result => { settled(); return result; });
    const download = webClient.downloadBlock({ node: "node", hash, outputPath }).then(result => { settled(); return result; });
    await vi.advanceTimersByTimeAsync(4999);
    expect(settled).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    const [summary, record] = await Promise.all([lookup, download]);
    expect(settled).toHaveBeenCalledTimes(2);
    expect(summary.hash).toBe(hash);
    expect(summary.txCount).toBeGreaterThan(0);
    expect(record).toEqual({ hash, outputPath, rawBytes: summary.serializedSize });
  });

  it("returns a suggested host download path for block downloads", async () => {
    const hash =
      "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

    const result = await webClient.getSuggestedBlockDownloadPath(hash);

    expect(result).toBe("downloads/blk-00000000-8ce26f.dat");
  });

  it("records mock API activity in recent events", async () => {
    vi.useFakeTimers();
    const handshake = webClient.handshake({ node: "seed.bitnodes.io:8333" });
    await vi.runAllTimersAsync();
    await handshake;
    const ping = webClient.ping("seed.bitnodes.io:8333");
    await vi.runAllTimersAsync();
    await ping;

    const recentEvents = webClient.getRecentEvents();
    await vi.runAllTimersAsync();
    const events = await recentEvents;

    expect(events.some((event) => event.message.includes("Mock ping round-trip completed"))).toBe(
      true,
    );
    expect(events.some((event) => event.message.includes("Mock handshake completed"))).toBe(true);
    expect(
      events.some((event) => event.message.includes("browser mode") || event.message.includes("demo mode")),
    ).toBe(true);
  });
});
