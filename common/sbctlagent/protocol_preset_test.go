package sbctlagent

import "testing"

func TestPresetSourcesAreRestricted(t *testing.T) {
	for _, kind := range []string{"vless_reality", "shadowsocks_2022", "anytls", "tuic", "trojan", "vmess", "hysteria2"} {
		t.Run(kind, func(t *testing.T) {
			preset := M{"kind": kind, "method": "2022-blake3-aes-128-gcm", "handshake_server": "example.org", "handshake_port": 443, "short_id": "abcde01234567890", "key_path": "/tls/key.pem", "certificate_path": "/tls/cert.pem", "ws_path": "/websocket", "unrelated": "ignore"}
			change := M{"preset": preset, "tag": "new-in", "port": 14443, "preset_secret": "sample"}
			src, err := protocolSource(M{}, nil, change)
			if err != nil || !isManagedProtocol(strVal(src["type"])) || src["unrelated"] != nil {
				t.Fatal(src, err)
			}
			if _, err := protocolSource(M{"inbounds": []any{M{"listen_port": 14443}}}, nil, change); err == nil {
				t.Fatal("accepted port collision")
			}
			if _, err := protocolSource(M{}, []M{{"tag": "new-in"}}, change); err == nil {
				t.Fatal("accepted disabled tag collision")
			}
		})
	}
	if _, err := protocolSource(M{}, nil, M{"tag": "unknown", "port": 14443, "preset": M{"kind": "other"}}); err == nil {
		t.Fatal("accepted unrecognized preset")
	}
}
