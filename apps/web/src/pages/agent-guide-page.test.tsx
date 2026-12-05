// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AgentGuidePage } from "./agent-guide-page";

const { mockGetAgentsGuideMarkdown } = vi.hoisted(() => ({
  mockGetAgentsGuideMarkdown: vi.fn(),
}));

vi.mock("@/lib/api/docs-http", () => ({
  getAgentsGuideMarkdown: mockGetAgentsGuideMarkdown,
  getAgentsGuideUrl: () => "http://127.0.0.1:8080/agents.md",
}));

afterEach(() => {
  cleanup();
  mockGetAgentsGuideMarkdown.mockReset();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("AgentGuidePage", () => {
  it("renders markdown and copies it", async () => {
    const markdown = "# btc-network Agent Guide\n\nUse OpenAPI.";
    const writeText = vi.fn().mockResolvedValue(undefined);
    mockGetAgentsGuideMarkdown.mockResolvedValue(markdown);
    vi.stubGlobal("navigator", {
      clipboard: { writeText },
    });

    render(<AgentGuidePage />);

    expect(await screen.findByText(/Use OpenAPI/i)).toBeTruthy();
    expect(screen.getByRole("region", { name: "Agent guide Markdown" }).textContent).toBe(markdown);
    expect(screen.getByRole("link", { name: "Raw" }).getAttribute("href")).toBe("http://127.0.0.1:8080/agents.md");
    fireEvent.click(screen.getByRole("button", { name: "Copy markdown" }));

    expect(writeText).toHaveBeenCalledWith(markdown);
    expect(await screen.findByRole("button", { name: "Copied" })).toBeTruthy();
  });

  it("shows an error when the guide cannot load", async () => {
    mockGetAgentsGuideMarkdown.mockRejectedValue(new Error("offline"));

    render(<AgentGuidePage />);

    expect(await screen.findByText("Could not load agents.md: offline")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toContain("Guide unavailable");
  });

  it("disables copying while loading", () => {
    mockGetAgentsGuideMarkdown.mockReturnValue(new Promise(() => {}));
    render(<AgentGuidePage />);
    expect(screen.getByText("Loading agent guide markdown.").getAttribute("role")).toBe("status");
    expect(screen.getByRole("button", { name: "Copy markdown" }).hasAttribute("disabled")).toBe(true);
    expect(screen.getByRole("button", { name: "Refresh agent guide" }).hasAttribute("disabled")).toBe(true);
  });

  it("keeps the source and Raw link available when the clipboard rejects copying", async () => {
    mockGetAgentsGuideMarkdown.mockResolvedValue("# Guide\n\nKeep this source.");
    vi.stubGlobal("navigator", { clipboard: { writeText: vi.fn().mockRejectedValue(new Error("denied")) } });
    render(<AgentGuidePage />);
    await screen.findByText(/Keep this source/);
    fireEvent.click(screen.getByRole("button", { name: "Copy markdown" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Open Raw");
    expect(screen.getByRole("region", { name: "Agent guide Markdown" }).textContent).toContain("Keep this source");
    expect(screen.getByRole("link", { name: "Raw" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Copied" })).toBeNull();
  });

  it("refreshes the source and resets copy feedback", async () => {
    mockGetAgentsGuideMarkdown.mockResolvedValueOnce("# First source").mockResolvedValueOnce("# Updated source");
    vi.stubGlobal("navigator", { clipboard: { writeText: vi.fn().mockResolvedValue(undefined) } });
    render(<AgentGuidePage />);
    await screen.findByText("# First source");
    fireEvent.click(screen.getByRole("button", { name: "Copy markdown" }));
    await screen.findByRole("button", { name: "Copied" });
    fireEvent.click(screen.getByRole("button", { name: "Refresh agent guide" }));
    await screen.findByText("# Updated source");
    expect(screen.getByRole("button", { name: "Copy markdown" })).toBeTruthy();
    expect(mockGetAgentsGuideMarkdown).toHaveBeenCalledTimes(2);
  });

  it("announces an empty guide without enabling copying", async () => {
    mockGetAgentsGuideMarkdown.mockResolvedValue("");
    render(<AgentGuidePage />);
    expect((await screen.findByText("No guide content available.")).getAttribute("role")).toBe("status");
    expect(screen.getByRole("button", { name: "Copy markdown" }).hasAttribute("disabled")).toBe(true);
  });

  it("clears the copy feedback timer on unmount", async () => {
    mockGetAgentsGuideMarkdown.mockResolvedValue("# Guide");
    vi.stubGlobal("navigator", { clipboard: { writeText: vi.fn().mockResolvedValue(undefined) } });
    const { unmount } = render(<AgentGuidePage />);
    await screen.findByText("# Guide");
    vi.useFakeTimers();
    await act(async () => fireEvent.click(screen.getByRole("button", { name: "Copy markdown" })));
    expect(screen.getByRole("button", { name: "Copied" })).toBeTruthy();
    expect(vi.getTimerCount()).toBe(1);
    unmount();
    expect(vi.getTimerCount()).toBe(0);
  });
});
