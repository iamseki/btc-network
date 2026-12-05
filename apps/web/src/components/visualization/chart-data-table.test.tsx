// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";

import { ChartDataTable } from "./chart-data-table";

afterEach(cleanup);

it("exposes full labels and exact values without requiring chart hover", () => {
  const { container } = render(
    <ChartDataTable title="Transport mix" rows={[{ label: "IPv4", value: 1200 }]} />,
  );
  const details = container.querySelector("details")!;
  fireEvent.click(screen.getByText("View chart data"));
  expect(details.open).toBe(true);
  expect(screen.getByRole("table", { name: "Transport mix data" })).toBeTruthy();
  expect(screen.getByRole("rowheader", { name: "IPv4" })).toBeTruthy();
  expect(screen.getByRole("cell", { name: (1200).toLocaleString() })).toBeTruthy();
});
