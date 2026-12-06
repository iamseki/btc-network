// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { SessionLogPanel } from "./session-log-panel";

afterEach(cleanup);

describe("SessionLogPanel", () => {
  it("preserves controlled expansion and clear actions in the opt-in theme", () => {
    const onToggle = vi.fn();
    const onClear = vi.fn();
    const events = [{ at: "2026-12-05T12:00:00Z", level: "error" as const, message: "Peer unavailable" }];
    const { rerender } = render(<SessionLogPanel events={events} isOpen={false} onToggle={onToggle} onClear={onClear} />);
    expect(screen.queryByRole("region", { name: "Session events" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Session log" }));
    expect(onToggle).toHaveBeenCalledTimes(1);
    rerender(<SessionLogPanel observatory events={events} isOpen onToggle={onToggle} onClear={onClear} />);
    expect(screen.getByRole("region", { name: "Session events" }).getAttribute("tabindex")).toBe("0");
    expect(screen.getByRole("button", { name: "Session log" }).getAttribute("aria-expanded")).toBe("true");
    expect(screen.queryByRole("button", { name: /Expand session log|Collapse session log/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Clear session log" }));
    expect(onClear).toHaveBeenCalledTimes(1);
    rerender(<SessionLogPanel observatory events={[]} isOpen onToggle={onToggle} onClear={onClear} />);
    expect(screen.getByRole("button", { name: "Clear session log" }).hasAttribute("disabled")).toBe(true);
  });

  it("keeps long summary and event content wrapped for narrow layouts", () => {
    const events = [
      {
        at: "2026-03-17T20:35:32.123456789Z",
        level: "warn" as const,
        message:
          "Long session log message for narrow layouts should wrap instead of colliding with badges or metadata in the header area.",
      },
    ];

    const { container } = render(
      <SessionLogPanel events={events} isOpen onToggle={vi.fn()} onClear={vi.fn()} />,
    );

    const summaryTrigger = container.querySelector('button[aria-controls="session-log-panel"]');
    expect(summaryTrigger).not.toBeNull();

    const summaryMessage = summaryTrigger?.querySelector("p.break-words");
    expect(summaryMessage).toBeNull();

    const truncatedSummaryMessage = summaryTrigger?.querySelector("p.truncate");
    expect(truncatedSummaryMessage).not.toBeNull();
    expect(truncatedSummaryMessage?.className).toContain("truncate");

    const timestamp = screen.getByText(events[0].at);
    expect(timestamp.className).toContain("break-all");

    const eventMessage = container.querySelector("#session-log-panel li p");
    expect(eventMessage).not.toBeNull();
    expect(eventMessage?.className).toContain("break-words");
  });
});
