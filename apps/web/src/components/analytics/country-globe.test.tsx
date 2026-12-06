// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { GeographicGlobeScene } from "../rendering/geographic-globe-scene";
import { CountryGlobe } from "./country-globe";

const { sceneRender, zoom, reset, state } = vi.hoisted(() => ({
  sceneRender: vi.fn(), zoom: vi.fn(), reset: vi.fn(), state: { fail: false },
}));

vi.mock("../rendering/geographic-globe-scene", async () => {
  const { forwardRef, useImperativeHandle } = await import("react");
  return {
    clearGlobeTexture: vi.fn(),
    GeographicGlobeScene: forwardRef((props, ref) => {
      if (state.fail) throw new Error("Texture unavailable");
      sceneRender(props);
      useImperativeHandle(ref, () => ({ zoom, reset }));
      return <div data-testid="geographic-scene" />;
    }),
  };
});

type SceneProps = Parameters<typeof GeographicGlobeScene>[0];
const countries = "US DE FR NL CA GB BR AU JP IN SG HK FI SE NO DK PL CZ ES IT CH AT RU MX ZA AR NZ ID BE CL CO IE KE UG ZM TH TN PT PH PE IR IS AE".split(" ").map((country, index) => ({ country, nodeCount: 1000 - index * 10 }));

beforeEach(() => {
  vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Browser fixture");
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockImplementation((() => ({ getExtension: () => null })) as unknown as HTMLCanvasElement["getContext"]);
});
afterEach(() => {
  cleanup(); vi.restoreAllMocks(); sceneRender.mockClear(); zoom.mockClear(); reset.mockClear(); state.fail = false;
});
async function lastScene() {
  await waitFor(() => expect(sceneRender).toHaveBeenCalled());
  return sceneRender.mock.lastCall![0] as SceneProps;
}

describe("CountryGlobe adapter", () => {
  it("maps valid aggregates to a sorted, bounded neutral scene and an exact data table", async () => {
    render(<CountryGlobe countries={[...countries, { country: "invalid", nodeCount: 9000 }, { country: "US", nodeCount: -1 }, { country: "FR", nodeCount: NaN }]} playback={null} />);
    const scene = await lastScene();
    expect(scene.markers).toHaveLength(32);
    expect(scene.markers[0]).toMatchObject({ id: "us", label: "US", value: 1000, lat: 39.5, lon: -98.35 });
    expect(scene.markers.at(-1)?.label).toBe("IE");
    expect(screen.getByRole("table").querySelectorAll("tbody tr")).toHaveLength(32);
    expect(screen.getByRole("button", { name: "Select US" })).toBeTruthy();
  });

  it("uses the real playback fraction, minimum population and live rotation speed", async () => {
    const playback = { isLive: true, playbackSnapshot: { successfulHandshakes: 2 }, finalSnapshot: { successfulHandshakes: 10 } };
    const { rerender } = render(<CountryGlobe countries={countries} playback={playback} summaryNodeCount={0} />);
    expect((await lastScene()).markers).toHaveLength(7);
    expect((await lastScene()).rotationSpeed).toBe(.22);
    expect(screen.getByText("0 crawled")).toBeTruthy();
    rerender(<CountryGlobe countries={countries} playback={{ ...playback, isLive: false, playbackSnapshot: { successfulHandshakes: 0 } }} />);
    expect((await lastScene()).markers).toHaveLength(3);
    expect((await lastScene()).rotationSpeed).toBe(.14);
  });

  it("wires mesh selection, hover, zoom and reset without losing returned counts", async () => {
    render(<CountryGlobe countries={countries} playback={null} />);
    await act(async () => (await lastScene()).onHover("de"));
    expect(screen.getByText("990 nodes")).toBeTruthy();
    await act(async () => (await lastScene()).onSelect("us"));
    expect(screen.getByText("1,000 nodes")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Select US" }).getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(screen.getByRole("button", { name: "Zoom out globe" }));
    expect(zoom).toHaveBeenCalledWith(1.12);
    fireEvent.click(screen.getByRole("button", { name: "Zoom in globe" }));
    expect(zoom).toHaveBeenCalledWith(.88);
    fireEvent.click(screen.getByRole("button", { name: "Reset globe view" }));
    expect(reset).toHaveBeenCalledOnce();
    expect((await lastScene()).selected).toBeNull();
    expect(screen.getByText("Crawler sweep")).toBeTruthy();
  });

  it("preserves explicit selection across replay population and clears pins absent from refreshed data", async () => {
    const { rerender } = render(<CountryGlobe countries={countries} playback={null} />);
    await lastScene();
    fireEvent.click(screen.getByRole("button", { name: "Select IE" }));
    expect((await lastScene()).selected).toBe("ie");
    rerender(<CountryGlobe countries={countries} playback={{ isLive: true, playbackSnapshot: { successfulHandshakes: 0 }, finalSnapshot: { successfulHandshakes: 10 } }} />);
    expect((await lastScene()).selected).toBe("ie");
    expect((await lastScene()).markers.map(marker => marker.id)).toContain("ie");
    fireEvent.click(screen.getByRole("button", { name: "Select US" }));
    rerender(<CountryGlobe countries={[{ country: "GB", nodeCount: 25 }]} playback={null} />);
    expect((await lastScene()).selected).toBeNull();
    expect((await lastScene()).markers[0]?.label).toBe("GB");
  });

  it("pauses background rendering and leaves preview controls read-only", async () => {
    const { rerender } = render(<CountryGlobe countries={countries} playback={null} paused />);
    expect((await lastScene()).active).toBe(false);
    rerender(<CountryGlobe countries={countries} playback={null} variant="preview" interactive={false} />);
    expect((await lastScene()).active).toBe(true);
    expect((await lastScene()).interactive).toBe(false);
    expect(screen.queryByRole("button", { name: "Zoom in globe" })).toBeNull();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("retains native data selection when WebGL is unavailable", () => {
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    render(<CountryGlobe countries={countries} playback={null} />);
    expect(screen.getByText("WebGL unavailable. Country counts and selection remain available below.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Select DE" }));
    expect(screen.getByText("990 nodes")).toBeTruthy();
    expect(sceneRender).not.toHaveBeenCalled();
  });

  it("keeps country data available after a renderer failure and supports retry", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    state.fail = true;
    render(<CountryGlobe countries={countries} playback={null} />);
    expect(await screen.findByText("Globe unavailable. Country counts remain available below.")).toBeTruthy();
    expect(screen.getByRole("table").querySelectorAll("tbody tr")).toHaveLength(32);
    state.fail = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry globe" }));
    expect(await screen.findByTestId("geographic-scene")).toBeTruthy();
  });
});
