import json, sys
from argus_headers import build_headers

v = json.load(open(sys.argv[1]))
fails = 0
for c in v["cases"]:
    got = build_headers(c["options"])
    if got != c["expected"]:
        print(f"  FAIL {c['name']}: got {got} want {c['expected']}"); fails += 1
print("SECURITY-HEADERS (python): all cases passed" if fails == 0 else f"SECURITY-HEADERS (python): {fails} failures")
sys.exit(0 if fails == 0 else 1)
