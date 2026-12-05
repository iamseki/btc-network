// @vitest-environment jsdom

import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";

import { ChartContainer, ChartTooltipContent } from "./chart";

afterEach(cleanup);

it("preserves chart accessibility attributes, caller styles, and configured tooltip labels", () => {
  render(
    <ChartContainer
      role="group"
      aria-label="Verified nodes by operator"
      style={{ height: 320 }}
      config={{ nodeCount: { label: "Verified nodes", color: "var(--color-chart-1)" } }}
    >
      <ChartTooltipContent active payload={[{ dataKey: "nodeCount", value: 42 }]} />
    </ChartContainer>,
  );

  const chart = screen.getByRole("group", { name: "Verified nodes by operator" });
  expect(chart.style.height).toBe("320px");
  expect(chart.style.getPropertyValue("--color-nodeCount")).toBe("var(--color-chart-1)");
  expect(screen.getByText("Verified nodes")).toBeTruthy();
  expect(screen.getByText("42")).toBeTruthy();
});
