# security-headers — CSP, HSTS, COOP/COEP, permissions-policy

> Part of the [Argus](https://github.com/Argus-Lib) security family.

A declarative builder for HTTP security headers, plus middleware. Every language
produces identical header maps from the shared [`spec/vectors`](spec/vectors).

## Layout

```
security-headers/
├── spec/vectors/        # options → expected header map
├── node/                # TS reference + Express/Fastify middleware
├── python/  go/  rust/  ruby/  php/   # ports, identical header maps
├── java/  cpp/  zig/    # skeletons
```

## Node quick start

```ts
import { argusSecurityHeaders } from "@argus/security-headers";

app.use(argusSecurityHeaders({
  csp: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], frameAncestors: ["'none'"] },
  hsts: 31536000, hstsIncludeSubDomains: true, hstsPreload: true,
  permissionsPolicy: { camera: [], geolocation: ["self"] },
}));
```

Defaults (secure): HSTS 1y, `X-Frame-Options: DENY`, `nosniff`,
`Referrer-Policy: strict-origin-when-cross-origin`, `COOP: same-origin`,
`COEP: require-corp`, `CORP: same-origin`. Disable any with `false`.

## Covers

| Header | Threat |
|---|---|
| `Content-Security-Policy` | XSS / data exfiltration / mixed content |
| `Strict-Transport-Security` | protocol downgrade, cookie theft over HTTP |
| `X-Frame-Options` / `frame-ancestors` | clickjacking |
| `X-Content-Type-Options` | MIME sniffing |
| `Referrer-Policy` | referrer leakage |
| `COOP` / `COEP` / `CORP` | Spectre-family cross-origin leaks, XS-Leaks |
| `Permissions-Policy` | feature abuse (camera, geolocation, …) |

## Conformance

```bash
make conformance    # every port reproduces spec/vectors/headers-v1.json
```

Verified ports: **Node · Python · Go · Rust · Ruby · PHP**.

## What it does NOT do

- **CSP can't save a vulnerable app** — it mitigates XSS impact, not the XSS itself. Fix output encoding.
- A wrong CSP (e.g. `unsafe-inline`, broad `*`) silently defeats the protection — review policies.
- Headers don't replace server-side authorization or input validation.

## License

Apache-2.0.
