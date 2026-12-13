import { describe, expect, it } from "vitest";
import { buildHeaders, buildCsp, cspDirective, buildPermissionsPolicy } from "../src/headers.js";

describe("csp", () => {
  it("kebab-cases directives", () => {
    expect(cspDirective("defaultSrc")).toBe("default-src");
    expect(cspDirective("frameAncestors")).toBe("frame-ancestors");
  });
  it("builds a policy string", () => {
    const csp = buildCsp({ defaultSrc: ["'self'"], scriptSrc: ["'self'", "https://cdn.example.com"], frameAncestors: ["'none'"] });
    expect(csp).toBe("default-src 'self'; script-src 'self' https://cdn.example.com; frame-ancestors 'none'");
  });
});

describe("permissions-policy", () => {
  it("formats features", () => {
    expect(buildPermissionsPolicy({ camera: [], geolocation: ["'self'"] })).toBe("camera=(), geolocation=('self')");
  });
});

describe("headers", () => {
  it("produces secure defaults", () => {
    const h = buildHeaders();
    expect(h["Strict-Transport-Security"]).toContain("max-age=31536000");
    expect(h["X-Frame-Options"]).toBe("DENY");
    expect(h["X-Content-Type-Options"]).toBe("nosniff");
    expect(h["Referrer-Policy"]).toBe("strict-origin-when-cross-origin");
    expect(h["Cross-Origin-Opener-Policy"]).toBe("same-origin");
    expect(h["Cross-Origin-Embedder-Policy"]).toBe("require-corp");
  });
  it("hsts options", () => {
    const h = buildHeaders({ hsts: 600, hstsIncludeSubDomains: true, hstsPreload: true });
    expect(h["Strict-Transport-Security"]).toBe("max-age=600; includeSubDomains; preload");
  });
  it("disables when false", () => {
    const h = buildHeaders({ hsts: false, frameOptions: false, noSniff: false, csp: false });
    expect(h["Strict-Transport-Security"]).toBeUndefined();
    expect(h["X-Frame-Options"]).toBeUndefined();
    expect(h["X-Content-Type-Options"]).toBeUndefined();
  });
  it("custom csp", () => {
    const h = buildHeaders({ csp: { defaultSrc: ["'none'"], imgSrc: ["'self'", "data:"] } });
    expect(h["Content-Security-Policy"]).toBe("default-src 'none'; img-src 'self' data:");
  });
});
