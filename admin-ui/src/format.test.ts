import { describe, expect, it } from "vitest";
import { bytes, duration, lines } from "./format";
import { qs } from "./api";

describe("format", () => {
  it("formats durations", () => {
    expect(duration(30)).toBe("30s");
    expect(duration(900)).toBe("15m");
    expect(duration(5400)).toBe("1.5h");
    expect(duration(172800)).toBe("2.0d");
  });
  it("formats sizes", () => {
    expect(bytes(512)).toBe("512 B");
    expect(bytes(1048576)).toBe("1.0 MiB");
  });
  it("splits lists", () => {
    expect(lines(" a\n\nb, c ")).toEqual(["a", "b", "c"]);
  });
  it("builds query strings without empty values", () => {
    expect(qs({ ip: "1.2.3.4", action: "", limit: 50, x: null })).toBe("?ip=1.2.3.4&limit=50");
  });
});
