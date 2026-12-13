use argus_security_headers::build_headers;
use serde_json::Value;

#[test]
fn vectors() {
    let raw = std::fs::read_to_string("../spec/vectors/headers-v1.json").unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    for c in v["cases"].as_array().unwrap() {
        let got = build_headers(&c["options"]);
        for (k, want) in c["expected"].as_object().unwrap() {
            assert_eq!(got.get(k).map(|s| s.as_str()), want.as_str(), "{}: {}", c["name"], k);
        }
    }
}
