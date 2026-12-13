"""Argus security-headers — Python port (zero deps). Mirrors node buildHeaders."""
from __future__ import annotations
import re


def _kebab(name: str) -> str:
    return re.sub(r"[A-Z]", lambda m: "-" + m.group(0).lower(), name)


def build_csp(csp: dict) -> str:
    parts = []
    for name, values in csp.items():
        if not values:
            continue
        parts.append(f"{_kebab(name)} {' '.join(values)}")
    return "; ".join(parts)


def build_permissions_policy(policies: dict) -> str:
    return ", ".join(f"{k}=()" if not v else f"{k}=({' '.join(v)})" for k, v in policies.items())


def build_headers(opts: dict | None = None) -> dict:
    opts = opts or {}
    h = {}
    csp = opts.get("csp", None)
    if csp is not False and csp is not None:
        h["Content-Security-Policy"] = build_csp(csp)
    hsts = opts.get("hsts", 31536000)
    if hsts:
        v = f"max-age={hsts}"
        if opts.get("hstsIncludeSubDomains"):
            v += "; includeSubDomains"
        if opts.get("hstsPreload"):
            v += "; preload"
        h["Strict-Transport-Security"] = v
    fo = opts.get("frameOptions", "DENY")
    if fo:
        h["X-Frame-Options"] = fo
    if opts.get("noSniff", True) is not False:
        h["X-Content-Type-Options"] = "nosniff"
    rp = opts.get("referrerPolicy", "strict-origin-when-cross-origin")
    if rp:
        h["Referrer-Policy"] = rp
    if opts.get("permissionsPolicy"):
        h["Permissions-Policy"] = build_permissions_policy(opts["permissionsPolicy"])
    coop = opts.get("coop", "same-origin")
    if coop:
        h["Cross-Origin-Opener-Policy"] = coop
    coep = opts.get("coep", "require-corp")
    if coep:
        h["Cross-Origin-Embedder-Policy"] = coep
    corp = opts.get("corp", "same-origin")
    if corp:
        h["Cross-Origin-Resource-Policy"] = corp
    return h
