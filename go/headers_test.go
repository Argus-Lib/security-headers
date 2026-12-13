package argusheaders

import (
	"encoding/json"
	"os"
	"testing"
)

func TestVectors(t *testing.T) {
	b, _ := os.ReadFile("../spec/vectors/headers-v1.json")
	var v struct {
		Cases []struct {
			Name     string                 `json:"name"`
			Options  map[string]interface{} `json:"options"`
			Expected map[string]string      `json:"expected"`
		} `json:"cases"`
	}
	json.Unmarshal(b, &v)
	for _, c := range v.Cases {
		var o Options
		if csp, ok := c.Options["csp"].(map[string]interface{}); ok {
			o.CSP = map[string][]string{}
			for k, vv := range csp {
				var arr []string
				for _, s := range vv.([]interface{}) { arr = append(arr, s.(string)) }
				o.CSP[k] = arr
			}
		}
		if pp, ok := c.Options["permissionsPolicy"].(map[string]interface{}); ok {
			o.PermissionsPolicy = map[string][]string{}
			for k, vv := range pp {
				var arr []string
				for _, s := range vv.([]interface{}) { arr = append(arr, s.(string)) }
				o.PermissionsPolicy[k] = arr
			}
		}
		if h, ok := c.Options["hsts"].(float64); ok { n := int64(h); o.HSTS = &n }
		if b, ok := c.Options["hstsIncludeSubDomains"].(bool); ok { o.HSTSIncludeSubDomains = b }
		if b, ok := c.Options["hstsPreload"].(bool); ok { o.HSTSPreload = b }
		if s, ok := c.Options["frameOptions"].(string); ok { o.FrameOptions = &s }
		if s, ok := c.Options["coop"].(string); ok { o.COOP = &s }
		if s, ok := c.Options["corp"].(string); ok { o.CORP = &s }
		if b, ok := c.Options["coep"].(bool); ok { _ = b; e := ""; o.COEP = &e }
		got := Build(o)
		for k, want := range c.Expected {
			if got[k] != want { t.Errorf("%s: %s = %q want %q", c.Name, k, got[k], want) }
		}
	}
}
