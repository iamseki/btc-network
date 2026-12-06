// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createPortal } from "react-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { PixelIcon } from "./pixel-icon";
import { useActivationShine } from "./use-activation-shine";

let reduced = false;
const mediaChanges = new Set<() => void>();

function Fixture({ onClick = vi.fn() }: { onClick?: () => void }) {
  const shine = useActivationShine();
  return <div onClickCapture={shine}>
    <button onClick={onClick}><PixelIcon name="refresh" />Refresh</button>
    <button disabled>Disabled</button>
    <button aria-disabled="true">Unavailable</button>
    <button data-activation-shine="off">Backdrop</button>
    <div data-activation-shine="off"><button>Embedded control</button></div>
    <a href="#raw" data-slot="button" onClick={event => event.preventDefault()}>Raw</a>
    <a href="#article" onClick={event => event.preventDefault()}>Article</a>
    {createPortal(<button>Portal action</button>, document.body)}
  </div>;
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal("matchMedia", vi.fn(() => ({
    get matches() { return reduced; },
    addEventListener: (_name: string, listener: () => void) => mediaChanges.add(listener),
    removeEventListener: (_name: string, listener: () => void) => mediaChanges.delete(listener),
  })));
});
afterEach(() => {
  cleanup(); vi.useRealTimers(); vi.unstubAllGlobals(); reduced = false; mediaChanges.clear();
});

describe("activation shine", () => {
  it("adds one decorative pass for a nested icon activation and preserves its action", () => {
    const onClick = vi.fn();
    render(<Fixture onClick={onClick} />);
    const button = screen.getByRole("button", { name: "Refresh" });
    fireEvent.click(button.querySelector("path")!);
    expect(onClick).toHaveBeenCalledOnce();
    expect(button.getAttribute("data-activation-shine")).toBe("active");
    expect(document.querySelectorAll('[data-activation-shine="active"]')).toHaveLength(1);
    expect(button.querySelector("svg")?.hasAttribute("data-activation-shine")).toBe(false);
    act(() => vi.advanceTimersByTime(700));
    expect(button.hasAttribute("data-activation-shine")).toBe(false);
  });

  it("restarts the running pass and its cleanup rather than queueing animations", () => {
    render(<Fixture />);
    const button = screen.getByRole("button", { name: "Refresh" });
    fireEvent.click(button);
    const running = { animationName: "activation-shine", currentTime: 250 };
    button.getAnimations = vi.fn(() => [running as unknown as Animation]);
    act(() => vi.advanceTimersByTime(250));
    fireEvent.click(button);
    expect(button.getAnimations).toHaveBeenCalledWith({ subtree: true });
    expect(running.currentTime).toBe(0);
    expect(vi.getTimerCount()).toBe(1);
    act(() => vi.advanceTimersByTime(699));
    expect(button.hasAttribute("data-activation-shine")).toBe(true);
    act(() => vi.advanceTimersByTime(1));
    expect(button.hasAttribute("data-activation-shine")).toBe(false);
  });

  it("ignores focus, hover, disabled controls, opt-outs and ordinary links", () => {
    render(<Fixture />);
    const refresh = screen.getByRole("button", { name: "Refresh" });
    fireEvent.focus(refresh); fireEvent.mouseOver(refresh);
    for (const name of ["Disabled", "Unavailable", "Backdrop", "Embedded control"]) {
      fireEvent.click(screen.getByRole("button", { name }));
    }
    fireEvent.click(screen.getByRole("link", { name: "Article" }));
    expect(document.querySelector('[data-activation-shine="active"]')).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("covers button links and portaled controls through the same React capture handler", () => {
    render(<Fixture />);
    for (const control of [screen.getByRole("link", { name: "Raw" }), screen.getByRole("button", { name: "Portal action" })]) {
      fireEvent.click(control);
      expect(control.getAttribute("data-activation-shine")).toBe("active");
    }
  });

  it("omits reduced-motion passes and clears active work when the preference changes", () => {
    render(<Fixture />);
    const button = screen.getByRole("button", { name: "Refresh" });
    fireEvent.click(button);
    reduced = true;
    act(() => mediaChanges.forEach(listener => listener()));
    expect(button.hasAttribute("data-activation-shine")).toBe(false);
    fireEvent.click(button);
    expect(button.hasAttribute("data-activation-shine")).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("cleans detached controls and cancels timers/listeners on unmount", () => {
    const { unmount } = render(<Fixture />);
    const button = screen.getByRole("button", { name: "Refresh" });
    fireEvent.click(button);
    button.remove();
    act(() => vi.advanceTimersByTime(700));
    expect(button.hasAttribute("data-activation-shine")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Portal action" }));
    unmount();
    expect(vi.getTimerCount()).toBe(0);
    expect(mediaChanges.size).toBe(0);
  });
});
