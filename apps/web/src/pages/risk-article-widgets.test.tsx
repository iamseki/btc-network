// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { RiskArticleWidget } from "./risk-article-widgets";

afterEach(cleanup);

describe("RiskArticleWidget", () => {
  it("identifies illustrative dashboard values without claiming a current run", () => {
    render(<RiskArticleWidget widgetType="sybil-dashboard" props={{}} />);
    expect(screen.getByText("Example data")).toBeTruthy();
    expect(screen.getByText("1,284")).toBeTruthy();
    expect(screen.getByText("illustrative finished run")).toBeTruthy();
    expect(screen.queryByText("Latest run")).toBeNull();
    expect(screen.getByText("203.0.113.0/24")).toBeTruthy();
    expect(screen.getByText("18 nodes / 86% uniform")).toBeTruthy();
  });

  it("preserves the four external references and their destinations", () => {
    render(<RiskArticleWidget widgetType="sybil-references" props={{}} />);
    const links = screen.getAllByRole("link");
    expect(links.map((link) => link.getAttribute("href"))).toEqual([
      "https://github.com/iamseki/btc-network/blob/main/docs/design_docs/BNDD-0016/BNDD-0016.md",
      "https://users.ece.cmu.edu/~adrian/731-sp04/readings/Douceur-sybil.pdf",
      "https://ieeexplore.ieee.org/document/8944507",
      "https://bitcoin.org/bitcoin.pdf",
    ]);
    expect(links.every((link) => link.getAttribute("target") === "_blank" && link.getAttribute("rel") === "noreferrer")).toBe(true);
  });

  it("exposes an unknown widget as a readable status", () => {
    render(<RiskArticleWidget widgetType="unsupported-example" props={{}} />);
    expect(screen.getByRole("status").textContent).toContain("unsupported-example");
  });
});
