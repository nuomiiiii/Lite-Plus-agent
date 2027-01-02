package coreadapter

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	xhttp "github.com/xtls/xray-core/common/protocol/http"
	xquic "github.com/xtls/xray-core/common/protocol/quic"
	xtls "github.com/xtls/xray-core/common/protocol/tls"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/transport"
	xreality "github.com/xtls/xray-core/transport/internet/reality"
	xinternettls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestXrayVersionIsLitePlusV2712(t *testing.T) {
	const want = "Lite-Plus v27.1.2"
	if XrayVersion != want {
		t.Fatalf("XrayVersion = %q, want %q", XrayVersion, want)
	}
	if got := NewXray().Version(); got != want {
		t.Fatalf("NewXray().Version() = %q, want %q", got, want)
	}
}

func TestXrayAntiCensorshipBackportsActive(t *testing.T) {
	// #7661: REALITY server disables Go DynamicRecordSizing to eliminate TLS record length ladder fingerprint.
	rcfg := (&xreality.Config{}).GetREALITYConfig()
	if !rcfg.DynamicRecordSizingDisabled {
		t.Fatal("REALITY server config must set DynamicRecordSizingDisabled=true (#7661)")
	}
	// #7725: Edge UA must include space before Edg/ to avoid DPI signature.
	if !strings.Contains(utils.MSEdgeUA, " Edg/") {
		t.Fatalf("MSEdgeUA missing space before Edg/: %q", utils.MSEdgeUA)
	}
	// #6472: tls.WithDestination populates ServerName for gRPC/TLS CA pinning when serverName is omitted.
	cfg := (&xinternettls.Config{}).GetTLSConfig(xinternettls.WithDestination(xnet.TCPDestination(xnet.DomainAddress("relay.example.com"), 443)))
	if cfg.ServerName != "relay.example.com" {
		t.Fatalf("WithDestination ServerName = %q, want %q", cfg.ServerName, "relay.example.com")
	}
	// #7432 (Go 1.26 adapted): random fingerprint pool only contains PQ-capable modern fingerprints,
	// while legacy explicit names remain resolvable in OtherFingerprints.
	for name := range xinternettls.ModernFingerprints {
		switch name {
		case "hellochrome_131", "hellochrome_133", "hellofirefox_148", "hellosafari_26_3":
		default:
			t.Fatalf("unexpected non-PQ fingerprint in ModernFingerprints: %q", name)
		}
	}
	if xinternettls.GetFingerprint("hellochrome_120") == nil {
		t.Fatal("legacy explicit fingerprint hellochrome_120 must remain resolvable")
	}
}

type panickingDispatcher struct {
	routing.Dispatcher
}

func (panickingDispatcher) DispatchLink(context.Context, xnet.Destination, *transport.Link) error {
	panic("simulated sniffer panic")
}

func TestXrayIPLimitDispatcherRecoversPanicAndReleasesHold(t *testing.T) {
	policy := newPolicyEngineWithRole("xray")
	policy.sync([]UserSpec{{
		ID:          "u-panic",
		UUID:        vlessAlice,
		DeviceLimit: 1,
	}}, nil)
	disp := &ipLimitDispatcher{Dispatcher: panickingDispatcher{}, policy: policy}

	makeCtx := func(ip string) context.Context {
		return session.ContextWithInbound(context.Background(), &session.Inbound{
			Tag:    "in-test",
			Source: xnet.TCPDestination(xnet.ParseAddress(ip), 12345),
			User:   &protocol.MemoryUser{Email: "u-panic"},
		})
	}
	dest := xnet.TCPDestination(xnet.ParseAddress("1.1.1.1"), 443)

	// 1) Synchronous DispatchLink path recovers panic and releases IP slot.
	inLink, outLink := newDispatcherLinks(context.Background())
	if err := disp.DispatchLink(makeCtx("198.51.100.1"), dest, outLink); err == nil {
		t.Fatal("DispatchLink expected error from recovered panic")
	}
	_ = inLink
	rel, ok := policy.acquireIP("u-panic", "198.51.100.2", 1)
	if !ok {
		t.Fatal("IP slot leaked after DispatchLink panic recovery")
	}
	rel()

	// 2) Async Dispatch path recovers child goroutine panic and releases IP slot.
	link, err := disp.Dispatch(makeCtx("198.51.100.3"), dest)
	if err != nil {
		t.Fatalf("Dispatch unexpected sync error: %v", err)
	}
	if _, err := link.Reader.ReadMultiBuffer(); err == nil {
		t.Fatal("expected read error after async dispatch panic recovery")
	}
	rel2, ok := policy.acquireIP("u-panic", "198.51.100.4", 1)
	if !ok {
		t.Fatal("IP slot leaked after async Dispatch panic recovery")
	}
	rel2()
}

func TestXrayQUICSnifferRejectsShortInitialPacketWithoutPanic(t *testing.T) {
	// Crafted QUIC v1 Initial packet shorter than hdrLen+4+AESBlockSize (GHSA-xqmr-94vq-cxvx / GHSA-9h6x-9r9m-5qw2).
	pkt := make([]byte, 0, 32)
	pkt = append(pkt, 0xC0)
	pkt = binary.BigEndian.AppendUint32(pkt, 0x00000001)
	pkt = append(pkt, 8, 1, 2, 3, 4, 5, 6, 7, 8)
	pkt = append(pkt, 0, 0, 0x08)
	pkt = append(pkt, 0, 0, 0, 0, 0, 0, 0, 0)

	if _, err := xquic.SniffQUIC(pkt); err == nil {
		t.Fatal("expected error for malformed short QUIC Initial packet")
	}
}

func TestXrayHTTPSnifferStopsAtHeaderEnd(t *testing.T) {
	req := []byte("POST /submit HTTP/1.1\r\nContent-Length: 24\r\n\r\nHost: evil.example\r\n")
	sh, err := xhttp.SniffHTTP(req, context.Background())
	if err == nil && sh != nil && sh.Domain() == "evil.example" {
		t.Fatalf("HTTP sniffer crossed CRLF header boundary and sniffed body Host: %q", sh.Domain())
	}
}

func TestXrayTLSSnifferRejectsEmptySNI(t *testing.T) {
	var ch []byte
	ch = append(ch, 0x01, 0x00, 0x00, 0x00)
	ch = append(ch, 0x03, 0x03)
	ch = append(ch, make([]byte, 32)...)
	ch = append(ch, 0x00)
	ch = append(ch, 0x00, 0x02, 0x13, 0x01)
	ch = append(ch, 0x01, 0x00)
	ext := []byte{0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00}
	ch = binary.BigEndian.AppendUint16(ch, uint16(len(ext)))
	ch = append(ch, ext...)
	bodyLen := len(ch) - 4
	ch[1] = byte(bodyLen >> 16)
	ch[2] = byte(bodyLen >> 8)
	ch[3] = byte(bodyLen)

	var h xtls.SniffHeader
	if err := xtls.ReadClientHello(ch, &h); err == nil {
		t.Fatal("expected error for TLS ClientHello with empty SNI")
	}
}

func TestXrayShadowsocksAEADRejectsOversizedUDPPacket(t *testing.T) {
	acc, err := (&shadowsocks.Account{
		Password:   "test-password",
		CipherType: shadowsocks.CipherType_AES_128_GCM,
	}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	mem := acc.(*shadowsocks.MemoryAccount)
	aead, ok := mem.Cipher.(*shadowsocks.AEADCipher)
	if !ok {
		t.Fatalf("unexpected cipher type %T", mem.Cipher)
	}
	b := buf.New()
	defer b.Release()
	b.Extend(buf.Size)
	if err := aead.EncodePacket(mem.Key, b); err == nil {
		t.Fatal("expected error when UDP packet leaves insufficient space for AEAD tag")
	}
}
