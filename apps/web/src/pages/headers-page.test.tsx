// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { HeadersPage } from "./headers-page";

const node = "seed.bitcoin.sipa.be:8333";
const snapshot = { node, height: 938408, rounds: 470, elapsedMs: 545450, bestBlockHash: "00000000000000000000772e80a1e5c0df1bc935b5f5c2cad5533234e068afde" };
const progress = { operationId: "op-1", node, phase: "requesting_headers" as const, roundsCompleted: 471, headersSeen: 940000, lastBatchCount: 1592, bestBlockHash: "1111111111111111111111111111111111111111111111111111111111111111", elapsedMs: 1000 };

afterEach(() => { cleanup(); vi.useRealTimers(); });
beforeEach(() => vi.useFakeTimers());

describe("HeadersPage", () => {
  it("shows indeterminate loading, documentation and a live elapsed clock", () => {
    render(<HeadersPage node={node} lastBlockHeight={null} isLoadingLastBlockHeight />);
    expect(screen.getByRole("progressbar", { name: "Chain height scan in progress" }).hasAttribute("aria-valuenow")).toBe(false);
    expect(screen.getByText("Starting scan")).toBeTruthy();
    expect(screen.getByRole("link", { name: /Bitcoin headers-first sync/i }).getAttribute("href")).toBe("https://btcinformation.org/en/developer-guide#headers-first");
    expect(screen.getByRole("button", { name: "Fetching..." }).hasAttribute("disabled")).toBe(true);
    act(() => vi.advanceTimersByTime(1000));
    expect(screen.getByText("Active for 1s.")).toBeTruthy();
  });

  it("keeps current progress separate from the last completed snapshot", () => {
    render(<HeadersPage node={node} lastBlockHeight={snapshot} lastBlockHeightProgress={progress} isLoadingLastBlockHeight onGetLastBlockHeight={vi.fn()} />);
    const scan = screen.getByRole("region", { name: "Scan" });
    const result = screen.getByRole("region", { name: "Tip snapshot" });
    expect(within(scan).getByText("Scanning headers")).toBeTruthy();
    expect(within(scan).getByText("940000")).toBeTruthy();
    expect(within(scan).getByText("1592")).toBeTruthy();
    expect(within(scan).getByText(progress.bestBlockHash)).toBeTruthy();
    expect(within(result).getByText("938408")).toBeTruthy();
    expect(within(result).getByText(snapshot.bestBlockHash)).toBeTruthy();
    expect(within(result).getByText(/Previous snapshot/)).toBeTruthy();
    expect(within(result).queryByText("940000")).toBeNull();
    act(() => vi.advanceTimersByTime(2000));
    expect(within(scan).getByText("Active for 2s.")).toBeTruthy();
  });

  it("requests the height only when a callback is available", () => {
    const onGetLastBlockHeight = vi.fn();
    const { rerender } = render(<HeadersPage node={node} lastBlockHeight={null} />);
    expect(screen.getByRole("button", { name: "Fetch Last Block Height" }).hasAttribute("disabled")).toBe(true);
    rerender(<HeadersPage node={node} lastBlockHeight={null} onGetLastBlockHeight={onGetLastBlockHeight} />);
    fireEvent.click(screen.getByRole("button", { name: "Fetch Last Block Height" }));
    expect(onGetLastBlockHeight).toHaveBeenCalledTimes(1);
  });

  it("shows the completed result without a redundant completion badge", () => {
    render(<HeadersPage node={node} lastBlockHeight={snapshot} lastBlockHeightProgress={{ ...progress, phase: "completed", lastBatchCount: 0 }} onGetLastBlockHeight={vi.fn()} />);
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(screen.queryByText("Completed")).toBeNull();
    expect(screen.getByRole("status").textContent).toBe("Tip snapshot updated.");
    expect(screen.getByText("545450 ms")).toBeTruthy();
    expect(screen.getByText("Last batch")).toBeTruthy();
    expect(screen.getByText("0")).toBeTruthy();
  });

  it("clears the clock and waiting effect on failure while retaining the old snapshot", () => {
    const props = { node, lastBlockHeight: snapshot, onGetLastBlockHeight: vi.fn() };
    const { rerender, unmount } = render(<HeadersPage {...props} isLoadingLastBlockHeight />);
    expect(vi.getTimerCount()).toBe(1);
    rerender(<HeadersPage {...props} isLoadingLastBlockHeight={false} error="peer unavailable" />);
    expect(vi.getTimerCount()).toBe(0);
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(screen.getByRole("alert").textContent).toContain("peer unavailable");
    expect(screen.getByText("938408")).toBeTruthy();
    expect(screen.getByText(/Previous snapshot/)).toBeTruthy();
    rerender(<HeadersPage {...props} isLoadingLastBlockHeight />);
    expect(vi.getTimerCount()).toBe(1);
    unmount();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("does not substitute a progress hash when the result has no hash", () => {
    render(<HeadersPage node={node} lastBlockHeight={{ ...snapshot, node: "other-peer.example:8333", bestBlockHash: null }} lastBlockHeightProgress={{ ...progress, phase: "completed" }} onGetLastBlockHeight={vi.fn()} />);
    expect(screen.getByText("Not reported")).toBeTruthy();
    expect(screen.queryByText(progress.bestBlockHash)).toBeNull();
    expect(screen.getByText("other-peer.example:8333").parentElement?.textContent).toContain("Snapshot from");
  });
});
