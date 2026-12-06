// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ConnectionPage } from "./connection-page";

const handshake = {
  node: "seed.bitcoin.sipa.be:8333",
  protocolVersion: 70016,
  services: "0x0000000000000009",
  serviceNames: ["NODE_NETWORK", "NODE_WITNESS"],
  userAgent: "/Satoshi:28.0.0/",
  startHeight: 938408,
  relay: true,
};

afterEach(() => {
  cleanup();
});

describe("ConnectionPage", () => {
  it("submits the handshake action from the form", () => {
    const onHandshake = vi.fn();
    const onNodeChange = vi.fn();

    render(
      <ConnectionPage
        node="seed.bitcoin.sipa.be:8333"
        lastHandshake={null}
        isRunning={false}
        onNodeChange={onNodeChange}
        onHandshake={onHandshake}
      />,
    );

    fireEvent.change(screen.getByRole("textbox", { name: "Peer address" }), { target: { value: "[2001:db8::1]:8333" } });
    expect(onNodeChange).toHaveBeenCalledWith("[2001:db8::1]:8333");
    fireEvent.submit(screen.getByRole("button", { name: "Run Handshake" }).closest("form")!);

    expect(onHandshake).toHaveBeenCalledTimes(1);
  });

  it("shows handshake results when available", () => {
    render(
      <ConnectionPage
        node="seed.bitcoin.sipa.be:8333"
        lastHandshake={handshake}
        isRunning={false}
        onNodeChange={() => {}}
        onHandshake={() => {}}
      />,
    );

    expect(screen.getByText("Protocol version")).toBeTruthy();
    expect(screen.getByText("70016")).toBeTruthy();
    expect(screen.getByText("NODE_NETWORK, NODE_WITNESS")).toBeTruthy();
    expect(screen.getByText("/Satoshi:28.0.0/")).toBeTruthy();
    expect(screen.queryByText("Response received")).toBeNull();
    expect(screen.getByRole("status").textContent).toBe("Peer summary updated.");
  });

  it("blocks repeated submission and exposes pending feedback", () => {
    const onHandshake = vi.fn();
    render(<ConnectionPage node={handshake.node} lastHandshake={null} isRunning onNodeChange={vi.fn()} onHandshake={onHandshake} />);
    const submit = screen.getByRole("button", { name: "Handshaking..." });
    expect(submit.hasAttribute("disabled")).toBe(true);
    expect(screen.getByRole("status").textContent).toBe("Handshaking");
    expect(screen.getByText("Waiting for the peer response.")).toBeTruthy();
    expect(screen.getByRole("progressbar", { name: "Handshake in progress" }).hasAttribute("aria-valuenow")).toBe(false);
    fireEvent.submit(submit.closest("form")!);
    expect(onHandshake).not.toHaveBeenCalled();
  });

  it("ends the waiting effect as soon as a response or failure arrives", () => {
    const props = { node: handshake.node, onNodeChange: vi.fn(), onHandshake: vi.fn() };
    const { rerender } = render(<ConnectionPage {...props} lastHandshake={null} isRunning />);
    expect(screen.getByRole("progressbar", { name: "Handshake in progress" })).toBeTruthy();
    rerender(<ConnectionPage {...props} lastHandshake={handshake} isRunning={false} />);
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(screen.queryByText("Response received")).toBeNull();
    expect(screen.getByRole("status").textContent).toBe("Peer summary updated.");
    rerender(<ConnectionPage {...props} lastHandshake={null} isRunning={false} error="peer unavailable" />);
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(screen.getByRole("alert").textContent).toContain("peer unavailable");
  });

  it("shows an actionable failure while allowing another attempt", () => {
    const onHandshake = vi.fn();
    render(<ConnectionPage node={handshake.node} lastHandshake={null} isRunning={false} error="peer timed out" onNodeChange={vi.fn()} onHandshake={onHandshake} />);
    expect(screen.getByRole("alert").textContent).toContain("peer timed out");
    expect(screen.getByRole("status").textContent).toBe("Failed");
    expect(screen.getByText(/Check the address and session log/)).toBeTruthy();
    fireEvent.submit(screen.getByRole("button", { name: "Run Handshake" }).closest("form")!);
    expect(onHandshake).toHaveBeenCalledTimes(1);
  });

  it("keeps the raw service flags when no named services are reported", () => {
    render(<ConnectionPage node={handshake.node} lastHandshake={{ ...handshake, serviceNames: [] }} isRunning={false} onNodeChange={vi.fn()} onHandshake={vi.fn()} />);
    expect(screen.getByText("None reported")).toBeTruthy();
    expect(screen.getByText(handshake.services)).toBeTruthy();
  });
});
