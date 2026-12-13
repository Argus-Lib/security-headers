//! Argus security headers — CSP / HSTS / COOP-COEP / permissions-policy builder.
use std::collections::BTreeMap;

fn kebab(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_uppercase() { out.push('-'); out.push(c.to_ascii_lowercase()); }
        else { out.push(c); }
    }
    out
}

pub fn build_csp(csp: &[(&str, Vec<&str>)]) -> String {
    csp.iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{} {}", kebab(k), v.join(" ")))
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn build_permissions(pp: &[(&str, Vec<&str>)]) -> String {
    pp.iter()
        .map(|(k, v)| if v.is_empty() { format!("{k}=()") } else { format!("{k}=({})", v.join(" ")) })
        .collect::<Vec<_>>()
        .join(", ")
}

fn csp_order(k: &str) -> usize {
    const ORDER: [&str; 10] = ["defaultSrc","scriptSrc","styleSrc","imgSrc","connectSrc","fontSrc","frameAncestors","objectSrc","baseUri","formAction"];
    ORDER.iter().position(|o| *o == k).unwrap_or(100)
}

pub fn build_headers(opts: &serde_json::Value) -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    if let Some(csp) = opts.get("csp").and_then(|c| c.as_object()) {
        let mut entries: Vec<(&String, &serde_json::Value)> = csp.iter().collect();
        entries.sort_by_key(|(k, _)| csp_order(k));
        let mut parts = Vec::new();
        for (k, v) in entries {
            if let Some(arr) = v.as_array() {
                let vals: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(String::from)).collect();
                if !vals.is_empty() { parts.push(format!("{} {}", kebab(k), vals.join(" "))); }
            }
        }
        h.insert("Content-Security-Policy".into(), parts.join("; "));
    }
    let hsts = opts.get("hsts").and_then(|v| v.as_i64()).unwrap_or(31_536_000);
    if hsts != 0 {
        let mut v = format!("max-age={hsts}");
        if opts.get("hstsIncludeSubDomains").and_then(|b| b.as_bool()).unwrap_or(false) { v.push_str("; includeSubDomains"); }
        if opts.get("hstsPreload").and_then(|b| b.as_bool()).unwrap_or(false) { v.push_str("; preload"); }
        h.insert("Strict-Transport-Security".into(), v);
    }
    let fo = opts.get("frameOptions").and_then(|v| v.as_str()).unwrap_or("DENY");
    if !fo.is_empty() { h.insert("X-Frame-Options".into(), fo.into()); }
    if opts.get("noSniff").and_then(|v| v.as_bool()).unwrap_or(true) { h.insert("X-Content-Type-Options".into(), "nosniff".into()); }
    let rp = opts.get("referrerPolicy").and_then(|v| v.as_str()).unwrap_or("strict-origin-when-cross-origin");
    if !rp.is_empty() { h.insert("Referrer-Policy".into(), rp.into()); }
    if let Some(pp) = opts.get("permissionsPolicy").and_then(|v| v.as_object()) {
        let mut parts = Vec::new();
        for (k, v) in pp {
            if let Some(arr) = v.as_array() {
                let vals: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(String::from)).collect();
                parts.push(if vals.is_empty() { format!("{k}=()") } else { format!("{k}=({})", vals.join(" ")) });
            }
        }
        h.insert("Permissions-Policy".into(), parts.join(", "));
    }
    let coop = opts.get("coop").and_then(|v| v.as_str()).unwrap_or("same-origin");
    if !coop.is_empty() { h.insert("Cross-Origin-Opener-Policy".into(), coop.into()); }
    let coep = opts.get("coep").and_then(|v| v.as_str()).unwrap_or("require-corp");
    if !coep.is_empty() { h.insert("Cross-Origin-Embedder-Policy".into(), coep.into()); }
    let corp = opts.get("corp").and_then(|v| v.as_str()).unwrap_or("same-origin");
    if !corp.is_empty() { h.insert("Cross-Origin-Resource-Policy".into(), corp.into()); }
    h
}
