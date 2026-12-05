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
  it("filters custom options, announces an empty match and preserves selected state", () => {
    render(<Example />);
    const trigger = screen.getByRole("combobox", { name: "Run detail view" });
    fireEvent.click(trigger);
    expect(screen.getAllByRole("option")[0]?.textContent).toBe("Overview");
    expect(screen.getByRole("option", { name: "Overview" }).getAttribute("aria-selected")).toBe("true");
    expect(screen.getByRole("listbox").closest(".retro-combobox-popup")?.parentElement).toBe(document.body);
    const search = screen.getByRole("combobox", { name: "Search run detail views" });
    expect(document.activeElement).toBe(search);
    fireEvent.change(search, { target: { value: "missing" } });
    expect(screen.getByRole("status").textContent).toBe("No matching views.");
    fireEvent.keyDown(search, { key: "Enter" });
    expect(trigger.textContent).toBe("Overview");
    fireEvent.change(search, { target: { value: "check" } });
    expect(screen.getAllByRole("option")).toHaveLength(1);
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
    const search = screen.getByRole("combobox", { name: "Search run detail views" });
    fireEvent.keyDown(search, { key: "ArrowDown" });
    expect(search.getAttribute("aria-activedescendant")).toBe(screen.getByRole("option", { name: "Checkpoints" }).id);
    fireEvent.keyDown(search, { key: "Enter" });
    expect(trigger.textContent).toBe("Checkpoints");
    fireEvent.click(trigger);
    fireEvent.keyDown(screen.getByRole("combobox", { name: "Search run detail views" }), { key: "ArrowDown" });
    fireEvent.keyDown(screen.getByRole("combobox", { name: "Search run detail views" }), { key: "Escape" });
    expect(trigger.textContent).toBe("Checkpoints");
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(trigger);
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
