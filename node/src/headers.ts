/** Security-header builder. Produces a header map from declarative options. */

export interface CspDirectives {
  defaultSrc?: string[];
  scriptSrc?: string[];
  styleSrc?: string[];
  imgSrc?: string[];
  connectSrc?: string[];
  fontSrc?: string[];
  frameAncestors?: string[];
  objectSrc?: string[];
  baseUri?: string[];
  formAction?: string[];
  [directive: string]: string[] | undefined;
}

export interface HeadersOptions {
  /** Content-Security-Policy directives (omit to skip). */
  csp?: CspDirectives | false;
  /** Strict-Transport-Security max-age in seconds (default 1y); false to skip. */
  hsts?: number | false;
  hstsIncludeSubDomains?: boolean;
  hstsPreload?: boolean;
  /** X-Frame-Options (default DENY). */
  frameOptions?: "DENY" | "SAMEORIGIN" | false;
  /** X-Content-Type-Options (default nosniff). */
  noSniff?: boolean;
  /** Referrer-Policy (default strict-origin-when-cross-origin). */
  referrerPolicy?: string | false;
  /** Permissions-Policy: feature -> allowlist. */
  permissionsPolicy?: Record<string, string[]>;
  /** Cross-Origin-Opener-Policy (default same-origin). */
  coop?: "same-origin" | "same-origin-allow-popups" | "unsafe-none" | false;
  /** Cross-Origin-Embedder-Policy (default require-corp). */
  coep?: "require-corp" | "credentialless" | "unsafe-none" | false;
  /** Cross-Origin-Resource-Policy. */
  corp?: "same-origin" | "same-site" | "cross-origin" | false;
}

/** kebab-case a CSP directive key: defaultSrc -> default-src. */
export function cspDirective(name: string): string {
  return name.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`);
}

export function buildCsp(csp: CspDirectives): string {
  const parts: string[] = [];
  for (const [name, values] of Object.entries(csp)) {
    if (!values || values.length === 0) continue;
    parts.push(`${cspDirective(name)} ${values.join(" ")}`);
  }
  return parts.join("; ");
}

export function buildPermissionsPolicy(policies: Record<string, string[]>): string {
  return Object.entries(policies)
    .map(([feature, allow]) => (allow.length === 0 ? `${feature}=()` : `${feature}=(${allow.join(" ")})`))
    .join(", ");
}

/** Build the full header map. */
export function buildHeaders(options: HeadersOptions = {}): Record<string, string> {
  const headers: Record<string, string> = {};

  if (options.csp && options.csp !== false) headers["Content-Security-Policy"] = buildCsp(options.csp);

  const hsts = options.hsts === undefined ? 31_536_000 : options.hsts;
  if (hsts) {
    let v = `max-age=${hsts}`;
    if (options.hstsIncludeSubDomains) v += "; includeSubDomains";
    if (options.hstsPreload) v += "; preload";
    headers["Strict-Transport-Security"] = v;
  }

  const fo = options.frameOptions === undefined ? "DENY" : options.frameOptions;
  if (fo) headers["X-Frame-Options"] = fo;

  if (options.noSniff !== false) headers["X-Content-Type-Options"] = "nosniff";

  const rp = options.referrerPolicy === undefined ? "strict-origin-when-cross-origin" : options.referrerPolicy;
  if (rp) headers["Referrer-Policy"] = rp;

  if (options.permissionsPolicy) headers["Permissions-Policy"] = buildPermissionsPolicy(options.permissionsPolicy);

  const coop = options.coop === undefined ? "same-origin" : options.coop;
  if (coop) headers["Cross-Origin-Opener-Policy"] = coop;

  const coep = options.coep === undefined ? "require-corp" : options.coep;
  if (coep) headers["Cross-Origin-Embedder-Policy"] = coep;

  const corp = options.corp === undefined ? "same-origin" : options.corp;
  if (corp) headers["Cross-Origin-Resource-Policy"] = corp;

  return headers;
}

/** Framework-agnostic middleware (Express/Connect/raw http). */
export function argusSecurityHeaders(options: HeadersOptions = {}) {
  const headers = buildHeaders(options);
  // biome-ignore lint/suspicious/noExplicitAny: duck-typed res
  return function securityHeaders(_req: any, res: any, next: (err?: unknown) => void): void {
    for (const [k, v] of Object.entries(headers)) res.setHeader?.(k, v);
    next();
  };
}

/** Fastify plugin. */
// biome-ignore lint/suspicious/noExplicitAny: fastify without a hard dep
export async function argusSecurityHeadersFastify(app: any, options: HeadersOptions) {
  const headers = buildHeaders(options);
  app.addHook("onSend", async (_req: unknown, reply: { header: (k: string, v: string) => void }) => {
    for (const [k, v] of Object.entries(headers)) reply.header(k, v);
  });
}
