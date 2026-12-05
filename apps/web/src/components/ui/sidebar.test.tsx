// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

import { SidebarNavButton } from "./sidebar";

afterEach(cleanup);

it("portals collapsed tooltips outside the rail, forwards focus and dismisses on Escape or scroll", () => {
  const onFocus = vi.fn();
  render(
    <aside>
      <SidebarNavButton title="Risk" collapsed active onFocus={onFocus} />
    </aside>,
  );
  const button = screen.getByRole("button", { name: "Risk" });
  expect(button.getAttribute("aria-current")).toBe("page");

  fireEvent.focus(button);
  const tooltip = screen.getByRole("tooltip");
  expect(tooltip.parentElement).toBe(document.body);
  expect(button.getAttribute("aria-describedby")).toBe(tooltip.id);
  expect(onFocus).toHaveBeenCalledOnce();

  fireEvent.keyDown(button, { key: "Escape" });
  expect(screen.queryByRole("tooltip")).toBeNull();

  fireEvent.pointerEnter(button);
  expect(screen.getByRole("tooltip").textContent).toBe("Risk");
  fireEvent.scroll(window);
  expect(screen.queryByRole("tooltip")).toBeNull();
});

it("does not create floating tooltips for expanded navigation", () => {
  render(<SidebarNavButton title="Risk" />);
  fireEvent.focus(screen.getByRole("button", { name: "Risk" }));
  expect(screen.queryByRole("tooltip")).toBeNull();
});
