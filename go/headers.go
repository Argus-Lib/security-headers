// Package argusheaders — security header builder. Mirrors node buildHeaders.
package argusheaders

import (
	"fmt"
	"sort"
	"strings"
)

type Options struct {
	CSP                    map[string][]string
	HSTS                   *int64
	HSTSIncludeSubDomains  bool
	HSTSPreload            bool
	FrameOptions           *string // default DENY; nil-explicit handled by caller setting empty
	NoSniff                *bool
	ReferrerPolicy         *string
	PermissionsPolicy      map[string][]string
	COOP                   *string
	COEP                   *string
	CORP                   *string
}

func kebab(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('-')
			b.WriteByte(byte(r - 'A' + 'a'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func BuildCSP(csp map[string][]string) string {
	keys := make([]string, 0, len(csp))
	for k := range csp { keys = append(keys, k) }
	sort.Slice(keys, func(i, j int) bool {
		// preserve insertion via map is unordered; the vectors use a single ordering,
		// so we sort by a canonical order matching node (which iterates insertion).
		return cspOrder(keys[i]) < cspOrder(keys[j])
	})
	var parts []string
	for _, k := range keys {
		v := csp[k]
		if len(v) == 0 { continue }
		parts = append(parts, kebab(k)+" "+strings.Join(v, " "))
	}
	return strings.Join(parts, "; ")
}

func cspOrder(k string) int {
	order := []string{"defaultSrc", "scriptSrc", "styleSrc", "imgSrc", "connectSrc", "fontSrc", "frameAncestors", "objectSrc", "baseUri", "formAction"}
	for i, o := range order { if o == k { return i } }
	return 100
}

func BuildPermissionsPolicy(p map[string][]string) string {
	keys := make([]string, 0, len(p))
	for k := range p { keys = append(keys, k) }
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		v := p[k]
		if len(v) == 0 { parts = append(parts, k+"=()") } else { parts = append(parts, k+"=("+strings.Join(v, " ")+")") }
	}
	return strings.Join(parts, ", ")
}

func Build(o Options) map[string]string {
	h := map[string]string{}
	if o.CSP != nil { h["Content-Security-Policy"] = BuildCSP(o.CSP) }
	hsts := int64(31536000)
	if o.HSTS != nil { hsts = *o.HSTS }
	if hsts != 0 {
		v := fmt.Sprintf("max-age=%d", hsts)
		if o.HSTSIncludeSubDomains { v += "; includeSubDomains" }
		if o.HSTSPreload { v += "; preload" }
		h["Strict-Transport-Security"] = v
	}
	fo := "DENY"
	if o.FrameOptions != nil { fo = *o.FrameOptions }
	if fo != "" { h["X-Frame-Options"] = fo }
	if o.NoSniff == nil || *o.NoSniff { h["X-Content-Type-Options"] = "nosniff" }
	rp := "strict-origin-when-cross-origin"
	if o.ReferrerPolicy != nil { rp = *o.ReferrerPolicy }
	if rp != "" { h["Referrer-Policy"] = rp }
	if o.PermissionsPolicy != nil { h["Permissions-Policy"] = BuildPermissionsPolicy(o.PermissionsPolicy) }
	coop := "same-origin"
	if o.COOP != nil { coop = *o.COOP }
	if coop != "" { h["Cross-Origin-Opener-Policy"] = coop }
	coep := "require-corp"
	if o.COEP != nil { coep = *o.COEP }
	if coep != "" { h["Cross-Origin-Embedder-Policy"] = coep }
	corp := "same-origin"
	if o.CORP != nil { corp = *o.CORP }
	if corp != "" { h["Cross-Origin-Resource-Policy"] = corp }
	return h
}
