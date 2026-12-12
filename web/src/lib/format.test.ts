import { describe, expect, it } from "vitest";
import { chunkFingerprint, formatBytes, formatRelative } from "./format";
import { b64urlToBuffer, bufferToB64url } from "./webauthn";

describe("format", () => {
  it("formats bytes in binary units", () => {
    expect(formatBytes(0, "en")).toBe("0 B");
    expect(formatBytes(1536, "en")).toBe("1.5 KiB");
    expect(formatBytes(5 * 1024 ** 3, "en")).toBe("5 GiB");
  });
  it("chunks fingerprints", () => {
    expect(chunkFingerprint("SHA256:abcdefgh1")).toEqual(["SHA256:", "abcd", "efgh", "1"]);
  });
  it("formats relative times", () => {
    const now = Date.parse("2026-01-01T12:00:00Z");
    expect(formatRelative("2026-01-01T11:55:00Z", "en", now)).toBe("5 minutes ago");
    expect(formatRelative(null, "en", now)).toBe("–");
  });
});

describe("base64url", () => {
  it("round-trips binary data", () => {
    const bytes = new Uint8Array([0, 255, 62, 63, 1, 2, 3]);
    const enc = bufferToB64url(bytes);
    expect(enc).not.toMatch(/[+/=]/);
    expect(new Uint8Array(b64urlToBuffer(enc))).toEqual(bytes);
  });
});
