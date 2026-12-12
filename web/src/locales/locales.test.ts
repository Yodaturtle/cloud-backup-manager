import { describe, expect, it } from "vitest";
import { de } from "./de";
import { en } from "./en";

const placeholders = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

describe("locales", () => {
  it("have identical keys", () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(de).sort());
  });
  it("use the same placeholders", () => {
    for (const k of Object.keys(de) as (keyof typeof de)[]) {
      expect(placeholders(en[k]), k).toEqual(placeholders(de[k]));
      expect(en[k].trim(), k).not.toBe("");
    }
  });
});
