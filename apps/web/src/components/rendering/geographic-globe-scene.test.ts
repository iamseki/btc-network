import { describe, expect, it } from "vitest";
import { geographicPosition } from "./geographic-globe-scene";

describe("geographic coordinate orientation", () => {
  it.each([
    [0, 0, [0, 0, 2]],
    [0, 90, [2, 0, 0]],
    [90, 0, [0, 2, 0]],
    [0, -90, [-2, 0, 0]],
  ] as const)("places latitude %s / longitude %s on the correct textured-sphere axis", (latitude, longitude, expected) => {
    const actual = geographicPosition(latitude, longitude, 2).toArray();
    expected.forEach((value, index) => expect(actual[index]).toBeCloseTo(value));
  });
});
