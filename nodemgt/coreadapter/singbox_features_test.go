package coreadapter

import (
	"context"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

func TestSingBoxContextOmitsTun(t *testing.T) {
	ctx := singBoxContext(context.Background())
	_, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(`{"inbounds":[{"type":"tun","tag":"tun-in"}]}`))
	if err == nil {
		t.Fatal("tun inbound should not be linked")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "tun") && !strings.Contains(strings.ToLower(err.Error()), "unknown") {
		t.Fatalf("want unknown tun, got %v", err)
	}
}

func TestSingBoxContextKeepsHysteria2(t *testing.T) {
	ctx := singBoxContext(context.Background())
	raw := []byte(`{"inbounds":[{"type":"hysteria2","tag":"hy2","listen":"127.0.0.1","listen_port":443}]}`)
	if _, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw); err != nil {
		t.Fatalf("hysteria2 must stay linked: %v", err)
	}
}

func TestSingBoxContextKeepsVLESS(t *testing.T) {
	ctx := singBoxContext(context.Background())
	raw := []byte(`{"inbounds":[{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":443,"users":[{"uuid":"11111111-1111-1111-1111-111111111111"}]}]}`)
	if _, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw); err != nil {
		t.Fatalf("vless must stay linked: %v", err)
	}
}

func TestSingBoxContextOmitsUnusedProtocols(t *testing.T) {
	ctx := singBoxContext(context.Background())
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{name: "tor-out", raw: `{"outbounds":[{"type":"tor","tag":"t"}]}`},
		{name: "ssh-out", raw: `{"outbounds":[{"type":"ssh","tag":"s","server":"127.0.0.1","server_port":22}]}`},
		{name: "snell-in", raw: `{"inbounds":[{"type":"snell","tag":"sn","listen":"127.0.0.1","listen_port":1080}]}`},
		{name: "naive-in", raw: `{"inbounds":[{"type":"naive","tag":"nv","listen":"127.0.0.1","listen_port":443}]}`},
		{name: "shadowtls-in", raw: `{"inbounds":[{"type":"shadowtls","tag":"st","listen":"127.0.0.1","listen_port":443}]}`},
		{name: "hysteria-v1-in", raw: `{"inbounds":[{"type":"hysteria","tag":"hy1","listen":"127.0.0.1","listen_port":443}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(tc.raw)); err == nil {
				t.Fatalf("%s should not be linked", tc.name)
			}
		})
	}
}
