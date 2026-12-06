// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { PeerToolsPage } from "./peer-tools-page";

afterEach(() => {
  cleanup();
});

describe("PeerToolsPage", () => {
  it("triggers ping and peer-address actions independently", () => {
    const onPing = vi.fn();
    const onGetAddr = vi.fn();

    render(
      <PeerToolsPage
        node="seed.bitcoin.sipa.be:8333"
        lastPing={null}
        lastAddrResult={null}
        isPinging={false}
        isGettingAddr={false}
        onPing={onPing}
        onGetAddr={onGetAddr}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /Ping seed\.bitcoin\.sipa\.be:8333/i }));
    fireEvent.click(
      screen.getByRole("button", { name: /Fetch Peer Addresses seed\.bitcoin\.sipa\.be:8333/i }),
    );

    expect(onPing).toHaveBeenCalledTimes(1);
    expect(onGetAddr).toHaveBeenCalledTimes(1);
  });

  it("renders returned ping and peer address results", () => {
    render(
      <PeerToolsPage
        node="seed.bitcoin.sipa.be:8333"
        lastPing={{
          node: "seed.bitcoin.sipa.be:8333",
          nonce: "0xfeedfacecafebeef",
          echoedNonce: "0xfeedfacecafebeef",
        }}
        lastAddrResult={{
          node: "seed.bitcoin.sipa.be:8333",
          addresses: [
            { address: "1.2.3.4", port: 8333, network: "ipv4" },
            { address: "2001:db8::1", port: 8333, network: "ipv6" },
          ],
        }}
        isPinging={false}
        isGettingAddr={false}
        onPing={() => {}}
        onGetAddr={() => {}}
      />,
    );

    expect(screen.getByText("Echoed nonce")).toBeTruthy();
    expect(screen.getAllByText("0xfeedfacecafebeef")).toHaveLength(2);
    expect(screen.getByText("1.2.3.4")).toBeTruthy();
    expect(screen.getByText("2001:db8::1")).toBeTruthy();
    expect(screen.getByText("Showing 1-2 of 2")).toBeTruthy();
  });

  it("paginates peer addresses with a default page size of 10", () => {
    render(
      <PeerToolsPage
        node="seed.bitcoin.sipa.be:8333"
        lastPing={null}
        lastAddrResult={{
          node: "seed.bitcoin.sipa.be:8333",
          addresses: Array.from({ length: 12 }, (_, index) => ({
            address: `10.0.0.${index + 1}`,
            port: 8333,
            network: "ipv4" as const,
          })),
        }}
        isPinging={false}
        isGettingAddr={false}
        onPing={() => {}}
        onGetAddr={() => {}}
      />,
    );

    const rowsOnFirstPage = screen.getAllByRole("row");
    expect(rowsOnFirstPage).toHaveLength(11);
    expect(screen.getByText("10.0.0.1")).toBeTruthy();
    expect(screen.getByText("Showing 1-10 of 12")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /next/i }));

    const rowsOnSecondPage = screen.getAllByRole("row");
    expect(rowsOnSecondPage).toHaveLength(3);
    expect(screen.queryByText("10.0.0.1")).toBeNull();
    expect(screen.getByText("Showing 11-12 of 12")).toBeTruthy();
  });

  it("allows the page size to be changed with the compact row selector", () => {
    render(
      <PeerToolsPage
        node="seed.bitcoin.sipa.be:8333"
        lastPing={null}
        lastAddrResult={{
          node: "seed.bitcoin.sipa.be:8333",
          addresses: Array.from({ length: 12 }, (_, index) => ({
            address: `172.16.0.${index + 1}`,
            port: 8333,
            network: "ipv4" as const,
          })),
        }}
        isPinging={false}
        isGettingAddr={false}
        onPing={() => {}}
        onGetAddr={() => {}}
      />,
    );

    fireEvent.click(screen.getByRole("combobox", { name: "Rows per page" }));
    fireEvent.click(screen.getByRole("option", { name: "25" }));

    expect(screen.getByText("172.16.0.12")).toBeTruthy();
    expect(screen.getByText("Showing 1-12 of 12")).toBeTruthy();
    expect(screen.queryByText(/Page \d+ of \d+/)).toBeNull();
  });

  it("sorts the address table by clicking the column headers", () => {
    render(
      <PeerToolsPage
        node="seed.bitcoin.sipa.be:8333"
        lastPing={null}
        lastAddrResult={{
          node: "seed.bitcoin.sipa.be:8333",
          addresses: [
            { address: "10.0.0.9", port: 18333, network: "ipv4" },
            { address: "10.0.0.2", port: 8333, network: "ipv6" },
            { address: "10.0.0.5", port: 18444, network: "torv3" },
          ],
        }}
        isPinging={false}
        isGettingAddr={false}
        onPing={() => {}}
        onGetAddr={() => {}}
      />,
    );

    const rowsBeforeSort = screen
      .getAllByRole("row")
      .slice(1)
      .map((row) => row.textContent);
    expect(rowsBeforeSort[0]).toContain("10.0.0.2");

    fireEvent.click(screen.getByRole("button", { name: /sort by port/i }));

    const rowsAfterPortAsc = screen
      .getAllByRole("row")
      .slice(1)
      .map((row) => row.textContent);
    expect(rowsAfterPortAsc[0]).toContain("8333");
    expect(rowsAfterPortAsc[1]).toContain("18333");
    expect(rowsAfterPortAsc[2]).toContain("18444");

    fireEvent.click(screen.getByRole("button", { name: /sort by network/i }));

    const rowsAfterNetworkAsc = screen
      .getAllByRole("row")
      .slice(1)
      .map((row) => row.textContent);
    expect(rowsAfterNetworkAsc[0]).toContain("ipv4");
    expect(rowsAfterNetworkAsc[1]).toContain("ipv6");
    expect(rowsAfterNetworkAsc[2]).toContain("torv3");

    fireEvent.click(screen.getByRole("button", { name: /sort by network/i }));

    const rowsAfterNetworkDesc = screen
      .getAllByRole("row")
      .slice(1)
      .map((row) => row.textContent);
    expect(rowsAfterNetworkDesc[0]).toContain("torv3");
    expect(rowsAfterNetworkDesc[2]).toContain("ipv4");
    expect(screen.getByRole("columnheader", { name: /Network/ }).getAttribute("aria-sort")).toBe("descending");
  });

  it("shows the empty address state without rendering the table", () => {
    render(
      <PeerToolsPage
        node="seed.bitcoin.sipa.be:8333"
        lastPing={null}
        lastAddrResult={{
          node: "seed.bitcoin.sipa.be:8333",
          addresses: [],
        }}
        isPinging={false}
        isGettingAddr={false}
        onPing={() => {}}
        onGetAddr={() => {}}
      />,
    );

    expect(screen.getByText("No peer addresses yet.")).toBeTruthy();
    expect(screen.getByRole("button", { name: /previous/i }).hasAttribute("disabled")).toBe(true);
    expect(screen.getByRole("button", { name: /next/i }).hasAttribute("disabled")).toBe(true);
  });

  it("keeps the other action available while one request is pending", () => {
    const props = { node: "peer.example:8333", lastPing: null, lastAddrResult: null, onPing: vi.fn(), onGetAddr: vi.fn() };
    const { rerender } = render(<PeerToolsPage {...props} isPinging isGettingAddr={false} />);
    expect(screen.getByRole("progressbar", { name: "Ping in progress" }).hasAttribute("aria-valuenow")).toBe(false);
    expect(screen.getByRole("button", { name: "Ping peer.example:8333" }).hasAttribute("disabled")).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Fetch Peer Addresses peer.example:8333" }));
    expect(props.onGetAddr).toHaveBeenCalledTimes(1);
    rerender(<PeerToolsPage {...props} isPinging={false} isGettingAddr />);
    expect(screen.getByRole("progressbar", { name: "Address discovery in progress" }).hasAttribute("aria-valuenow")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Ping peer.example:8333" }));
    expect(props.onPing).toHaveBeenCalledTimes(1);
  });

  it("removes each waiting effect when requests finish or fail", () => {
    const props = { node: "peer.example:8333", onPing: vi.fn(), onGetAddr: vi.fn() };
    const { rerender } = render(<PeerToolsPage {...props} lastPing={null} lastAddrResult={null} isPinging isGettingAddr />);
    expect(screen.getAllByRole("progressbar")).toHaveLength(2);
    rerender(<PeerToolsPage {...props} lastPing={{ node: props.node, nonce: "0x1234", echoedNonce: "0x1234" }} lastAddrResult={null} isPinging={false} isGettingAddr />);
    expect(screen.queryByRole("progressbar", { name: "Ping in progress" })).toBeNull();
    expect(screen.getByRole("progressbar", { name: "Address discovery in progress" })).toBeTruthy();
    rerender(<PeerToolsPage {...props} lastPing={null} lastAddrResult={null} isPinging={false} isGettingAddr={false} pingError="ping failed" addrError="address request failed" />);
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(screen.getAllByRole("alert")).toHaveLength(2);
  });

  it("retains and identifies the previous response when a refresh fails", () => {
    render(<PeerToolsPage node="new-peer.example:8333" lastPing={{ node: "old-peer.example:8333", nonce: "0x1234", echoedNonce: "0x1234" }} lastAddrResult={null} isPinging={false} pingError="timed out" onPing={vi.fn()} onGetAddr={vi.fn()} />);
    expect(screen.getByRole("alert").textContent).toContain("Ping failed: timed out");
    expect(screen.getByText("old-peer.example:8333").parentElement?.textContent).toContain("Previous result from");
    expect(screen.getAllByText("0x1234")).toHaveLength(2);
  });

  it("disables address discovery when no callback is supplied", () => {
    render(<PeerToolsPage node="peer.example:8333" lastPing={null} lastAddrResult={null} isPinging={false} onPing={vi.fn()} />);
    expect(screen.getByRole("button", { name: "Fetch Peer Addresses peer.example:8333" }).hasAttribute("disabled")).toBe(true);
  });

  it("clamps the current page when a new address result is smaller", () => {
    const props = { node: "peer.example:8333", lastPing: null, isPinging: false, onPing: vi.fn(), onGetAddr: vi.fn() };
    const addresses = Array.from({ length: 12 }, (_, index) => ({ address: `10.0.0.${index + 1}`, network: "ipv4" as const, port: 8333 }));
    const { rerender } = render(<PeerToolsPage {...props} lastAddrResult={{ node: props.node, addresses }} />);
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(screen.getByText("Showing 11-12 of 12")).toBeTruthy();
    rerender(<PeerToolsPage {...props} lastAddrResult={{ node: props.node, addresses: addresses.slice(0, 2) }} />);
    expect(screen.getByText("Showing 1-2 of 2")).toBeTruthy();
    expect(screen.queryByText(/Page \d+ of \d+/)).toBeNull();
    expect(screen.getByRole("region", { name: "Peer address directory" }).getAttribute("tabindex")).toBe("0");
  });
  it("keeps a single footer range while paging through a 50-address example", () => {
    const node = "peer.example:8333";
    const addresses = Array.from({ length: 50 }, (_, index) => ({ address: `192.0.2.${index + 1}`, port: 8333, network: "ipv4" as const }));
    render(<PeerToolsPage node={node} lastPing={null} lastAddrResult={{ node, addresses }} isPinging={false} onPing={vi.fn()} onGetAddr={vi.fn()} />);
    const footer = screen.getByRole("navigation", { name: "Peer address pages" });
    expect(within(footer).getByText("Showing 1-10 of 50")).toBeTruthy();
    expect(screen.queryByText(/Page \d+ of \d+/)).toBeNull();
    fireEvent.click(within(footer).getByRole("button", { name: "Next page" }));
    expect(within(footer).getByText("Showing 11-20 of 50")).toBeTruthy();
    fireEvent.click(within(footer).getByRole("combobox", { name: "Rows per page" }));
    fireEvent.click(screen.getByRole("option", { name: "25" }));
    expect(within(footer).getByText("Showing 1-25 of 50")).toBeTruthy();
    fireEvent.click(within(footer).getByRole("button", { name: "Next page" }));
    expect(within(footer).getByText("Showing 26-50 of 50")).toBeTruthy();
    expect(within(footer).getByRole("button", { name: "Next page" }).hasAttribute("disabled")).toBe(true);
    fireEvent.click(within(footer).getByRole("combobox", { name: "Rows per page" }));
    fireEvent.click(screen.getByRole("option", { name: "50" }));
    expect(within(footer).getByText("Showing 1-50 of 50")).toBeTruthy();
    expect(within(footer).getByRole("button", { name: "Previous page" }).hasAttribute("disabled")).toBe(true);
  });

});
