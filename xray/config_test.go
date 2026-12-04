package xray

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"
)

// TestGeneratedConfigsAreValid checks that the JSON configuration generated for
// every supported protocol is still accepted by the xray-core version we build
// against.
//
// Upstream changes the outbound settings schema from time to time (for example
// the legacy "vnext"/"servers" arrays were replaced by a flat "address"/"port"
// layout), which silently breaks every builder until the schema is adapted.
// Validating the generated JSON against the real loader keeps that honest.
func TestGeneratedConfigsAreValid(t *testing.T) {
	tests := []struct {
		name string
		gen  func() ([]byte, error)
	}{
		{
			name: "trojan",
			gen: func() ([]byte, error) {
				u, err := url.Parse("trojan://password@example.com:443?security=tls&sni=example.com&type=ws&host=example.com&path=/ws")
				if err != nil {
					return nil, err
				}
				cfg, _, err := TrojanToXRay(u, 0)
				return cfg, err
			},
		},
		{
			name: "vless",
			gen: func() ([]byte, error) {
				u, err := url.Parse("vless://8a70d36b-dfb9-40cf-802e-70a82bc80ae2@example.com:443?encryption=none&security=tls&sni=example.com&type=ws&host=example.com&path=/ws")
				if err != nil {
					return nil, err
				}
				vu, err := ParseVlessURL(u)
				if err != nil {
					return nil, err
				}
				cfg, _, err := VlessToXRay(vu, 0)
				return cfg, err
			},
		},
		{
			name: "vmess",
			gen: func() ([]byte, error) {
				payload, err := json.Marshal(map[string]interface{}{
					"v":    "2",
					"ps":   "test",
					"add":  "example.com",
					"port": "443",
					"id":   "8a70d36b-dfb9-40cf-802e-70a82bc80ae2",
					"aid":  "0",
					"net":  "ws",
					"type": "none",
					"host": "example.com",
					"path": "/ws",
					"tls":  "tls",
					"sni":  "example.com",
				})
				if err != nil {
					return nil, err
				}
				u, err := url.Parse("vmess://" + base64.StdEncoding.EncodeToString(payload))
				if err != nil {
					return nil, err
				}
				vmu, err := ParseVmessURL(u)
				if err != nil {
					return nil, err
				}
				cfg, _, err := VmessToXRay(vmu.Config, 0)
				return cfg, err
			},
		},
		{
			name: "ssr",
			gen: func() ([]byte, error) {
				password := base64.RawURLEncoding.EncodeToString([]byte("password"))
				main := "example.com:443:auth_aes128_md5:aes-128-gcm:plain:" + password
				raw := main + "/?obfs=plain&protoparam=&remarks=test"
				u, err := url.Parse("ssr://" + base64.RawURLEncoding.EncodeToString([]byte(raw)))
				if err != nil {
					return nil, err
				}
				cfg, _, err := SSRToXRay(u, 0)
				return cfg, err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := tt.gen()
			if err != nil {
				t.Fatalf("failed to generate config: %v", err)
			}

			if _, err := serial.LoadJSONConfig(bytes.NewReader(raw)); err != nil {
				t.Fatalf("generated config is rejected by xray-core: %v\nconfig:\n%s", err, raw)
			}
		})
	}
}
