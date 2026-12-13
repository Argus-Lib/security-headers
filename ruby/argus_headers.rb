# frozen_string_literal: true
module ArgusHeaders
  module_function
  def kebab(n)
    n.gsub(/[A-Z]/) { |m| "-" + m.downcase }
  end
  def build_csp(csp)
    csp.reject { |_, v| v.nil? || v.empty? }.map { |k, v| "#{kebab(k.to_s)} #{v.join(' ')}" }.join("; ")
  end
  def build_pp(pp)
    pp.map { |k, v| v.empty? ? "#{k}=()" : "#{k}=(#{v.join(' ')})" }.join(", ")
  end
  def build(opts = {})
    h = {}
    h["Content-Security-Policy"] = build_csp(opts[:csp]) if opts[:csp] && opts[:csp] != false
    hsts = opts.key?(:hsts) ? opts[:hsts] : 31_536_000
    if hsts && hsts != false
      v = "max-age=#{hsts}"
      v += "; includeSubDomains" if opts[:hstsIncludeSubDomains]
      v += "; preload" if opts[:hstsPreload]
      h["Strict-Transport-Security"] = v
    end
    fo = opts.key?(:frameOptions) ? opts[:frameOptions] : "DENY"
    h["X-Frame-Options"] = fo if fo
    h["X-Content-Type-Options"] = "nosniff" unless opts[:noSniff] == false
    rp = opts.key?(:referrerPolicy) ? opts[:referrerPolicy] : "strict-origin-when-cross-origin"
    h["Referrer-Policy"] = rp if rp
    h["Permissions-Policy"] = build_pp(opts[:permissionsPolicy]) if opts[:permissionsPolicy]
    coop = opts.key?(:coop) ? opts[:coop] : "same-origin"
    h["Cross-Origin-Opener-Policy"] = coop if coop
    coep = opts.key?(:coep) ? opts[:coep] : "require-corp"
    h["Cross-Origin-Embedder-Policy"] = coep if coep
    corp = opts.key?(:corp) ? opts[:corp] : "same-origin"
    h["Cross-Origin-Resource-Policy"] = corp if corp
    h
  end
end
