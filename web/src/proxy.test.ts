import { describe, expect, it } from "vitest";

import { isUsableToken } from "./proxy";

const b64url = (o: object) => btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const jwt = (payload: object, header: object = { alg: "HS256", typ: "JWT" }) =>
  `${b64url(header)}.${b64url(payload)}.c2lnbmF0dXJl`;

describe("isUsableToken", () => {
  const now = 1_800_000_000;

  it("accepts a well-formed, unexpired HS256 JWT", () => {
    expect(isUsableToken(jwt({ sub: "admin", exp: now + 60 }), now)).toBe(true);
  });

  it("rejects missing, arbitrary and malformed cookies", () => {
    expect(isUsableToken(undefined, now)).toBe(false);
    expect(isUsableToken("", now)).toBe(false);
    expect(isUsableToken("x", now)).toBe(false);
    expect(isUsableToken("a.b.c", now)).toBe(false);
    expect(isUsableToken(`${jwt({ exp: now + 60 })}.extra`, now)).toBe(false);
  });

  it("rejects expired, not-yet-valid and exp-less tokens", () => {
    expect(isUsableToken(jwt({ exp: now - 1 }), now)).toBe(false);
    expect(isUsableToken(jwt({ exp: now + 60, nbf: now + 30 }), now)).toBe(false);
    expect(isUsableToken(jwt({ sub: "admin" }), now)).toBe(false);
  });

  it("rejects unexpected algorithms such as none", () => {
    expect(isUsableToken(jwt({ exp: now + 60 }, { alg: "none" }), now)).toBe(false);
  });
});
