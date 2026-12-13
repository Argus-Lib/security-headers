<?php
declare(strict_types=1);
namespace ArgusHeaders;
final class Builder {
    public static function kebab(string $n): string { return preg_replace_callback('/[A-Z]/', fn($m) => '-' . strtolower($m[0]), $n); }
    public static function buildCsp(array $csp): string {
        $parts = [];
        foreach ($csp as $k => $v) { if (!$v) continue; $parts[] = self::kebab($k) . ' ' . implode(' ', $v); }
        return implode('; ', $parts);
    }
    public static function buildPp(array $pp): string {
        $parts = [];
        foreach ($pp as $k => $v) { $parts[] = empty($v) ? "$k=()" : "$k=(" . implode(' ', $v) . ")"; }
        return implode(', ', $parts);
    }
    public static function build(array $o = []): array {
        $h = [];
        if (isset($o['csp']) && $o['csp'] !== false) $h['Content-Security-Policy'] = self::buildCsp($o['csp']);
        $hsts = $o['hsts'] ?? 31536000;
        if ($hsts) {
            $v = "max-age=$hsts";
            if (!empty($o['hstsIncludeSubDomains'])) $v .= '; includeSubDomains';
            if (!empty($o['hstsPreload'])) $v .= '; preload';
            $h['Strict-Transport-Security'] = $v;
        }
        $fo = array_key_exists('frameOptions', $o) ? $o['frameOptions'] : 'DENY';
        if ($fo) $h['X-Frame-Options'] = $fo;
        if (!isset($o['noSniff']) || $o['noSniff'] !== false) $h['X-Content-Type-Options'] = 'nosniff';
        $rp = array_key_exists('referrerPolicy', $o) ? $o['referrerPolicy'] : 'strict-origin-when-cross-origin';
        if ($rp) $h['Referrer-Policy'] = $rp;
        if (!empty($o['permissionsPolicy'])) $h['Permissions-Policy'] = self::buildPp($o['permissionsPolicy']);
        $coop = array_key_exists('coop', $o) ? $o['coop'] : 'same-origin';
        if ($coop) $h['Cross-Origin-Opener-Policy'] = $coop;
        $coep = array_key_exists('coep', $o) ? $o['coep'] : 'require-corp';
        if ($coep) $h['Cross-Origin-Embedder-Policy'] = $coep;
        $corp = array_key_exists('corp', $o) ? $o['corp'] : 'same-origin';
        if ($corp) $h['Cross-Origin-Resource-Policy'] = $corp;
        return $h;
    }
}
