// @vitest-environment jsdom
import { useState } from "react";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { Combobox } from "./combobox";

const options = [
  { value: "overview", label: "Overview" },
  { value: "checkpoints", label: "Checkpoints" },
  { value: "failures", label: "Failures" },
  { value: "network", label: "Network" },
];

function Example({ disabled = false }: { disabled?: boolean }) {
  const [value, setValue] = useState("overview");
  return <Combobox label="Run detail view" options={options} value={value} onValueChange={setValue} disabled={disabled} />;
}

afterEach(cleanup);

describe("Combobox", () => {
  it("exposes all choices without a search field and preserves selected state", () => {
    render(<Example />);
    const trigger = screen.getByRole("combobox", { name: "Run detail view" });
    fireEvent.click(trigger);
    expect(screen.getAllByRole("option")[0]?.textContent).toBe("Overview");
    expect(screen.getByRole("option", { name: "Overview" }).getAttribute("aria-selected")).toBe("true");
    expect(screen.getByRole("listbox").closest(".retro-combobox-popup")?.parentElement).toBe(document.body);
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.getAllByRole("combobox")).toHaveLength(1);
    expect(document.activeElement).toBe(trigger);
    expect(screen.getAllByRole("option")).toHaveLength(4);
    fireEvent.click(screen.getByRole("option", { name: "Checkpoints" }));
    expect(trigger.textContent).toBe("Checkpoints");
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(document.activeElement).toBe(trigger);
    fireEvent.click(trigger);
    expect(screen.getByRole("option", { name: "Checkpoints" }).getAttribute("aria-selected")).toBe("true");
  });

  it("supports arrow selection and Escape without changing the selected value", () => {
    render(<Example />);
    const trigger = screen.getByRole("combobox", { name: "Run detail view" });
    fireEvent.keyDown(trigger, { key: "ArrowDown" });
    fireEvent.keyDown(trigger, { key: "ArrowDown" });
    expect(trigger.getAttribute("aria-activedescendant")).toBe(screen.getByRole("option", { name: "Checkpoints" }).id);
    fireEvent.keyDown(trigger, { key: "Enter" });
    expect(trigger.textContent).toBe("Checkpoints");
    fireEvent.click(trigger);
    fireEvent.keyDown(trigger, { key: "End" });
    expect(trigger.getAttribute("aria-activedescendant")).toBe(screen.getByRole("option", { name: "Network" }).id);
    fireEvent.keyDown(trigger, { key: "Home" });
    expect(trigger.getAttribute("aria-activedescendant")).toBe(screen.getByRole("option", { name: "Overview" }).id);
    fireEvent.keyDown(trigger, { key: "Escape" });
    expect(trigger.textContent).toBe("Checkpoints");
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(trigger);
    fireEvent.click(trigger);
    fireEvent.keyDown(trigger, { key: "Tab" });
    expect(screen.queryByRole("listbox")).toBeNull();
  });

  it("dismisses outside and stays closed when disabled during loading", () => {
    const { rerender } = render(<Example />);
    const trigger = screen.getByRole("combobox", { name: "Run detail view" });
    fireEvent.click(trigger);
    fireEvent.pointerDown(document.body);
    expect(screen.queryByRole("listbox")).toBeNull();
    fireEvent.click(trigger);
    rerender(<Example disabled />);
    expect(screen.queryByRole("listbox")).toBeNull();
    rerender(<Example />);
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
  });
});
