# frozen_string_literal: true
require "json"
require_relative "argus_headers"
v = JSON.parse(File.read(ARGV[0]))
fails = 0
v["cases"].each do |c|
  o = c["options"].transform_keys(&:to_sym)
  o[:csp] = o[:csp].transform_keys(&:to_sym) if o[:csp].is_a?(Hash)
  o[:permissionsPolicy] = o[:permissionsPolicy].transform_keys(&:to_sym) if o[:permissionsPolicy].is_a?(Hash)
  got = ArgusHeaders.build(o)
  if got != c["expected"]
    puts "  FAIL #{c['name']}"; fails += 1
  end
end
puts fails.zero? ? "SECURITY-HEADERS (ruby): all cases passed" : "SECURITY-HEADERS (ruby): #{fails} failures"
exit(fails.zero? ? 0 : 1)
