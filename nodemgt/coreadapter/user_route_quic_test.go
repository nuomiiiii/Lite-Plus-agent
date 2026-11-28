//go:build with_quic

package coreadapter

import (
	"testing"
	"time"

	_ "github.com/sagernet/sing-box/protocol/hysteria2"
	_ "github.com/sagernet/sing-box/protocol/tuic"
)

func TestLiveUserRouteHysteria2AndTUIC(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	dest := echo.Addr().String()
	udpEcho := startUDPEcho(t)
	defer udpEcho.Close()
	udpDest := udpEcho.LocalAddr().String()
	certPEM, keyPEM := testPEMs(t)
	users := testSplitUsers()
	payload := []byte("quic-split")
	stream := `{"network":"quic","security":"tls","tlsSettings":{"serverName":"localhost"}}`

	t.Run("sing-box/hysteria2", func(t *testing.T) {
		core := NewSingBox()
		defer core.Stop()
		exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
		port := freeUDPPort(t)
		startSplitCore(t, core, InboundSpec{
			ID: "in1", Core: "sing-box", Listen: "127.0.0.1", Port: port, Protocol: "hysteria2",
			CertPEM: certPEM, KeyPEM: keyPEM, StreamJSON: stream,
		}, users, exits)
		time.Sleep(150 * time.Millisecond)
		for i, pass := range []string{"pwa", "pwb", "pwc"} {
			settings := clientSettings("127.0.0.1", port, map[string]any{
				"password": pass, "transport": "quic", "security": "tls",
				"sni": "localhost", "fingerprint": "chrome", "insecure": true,
			})
			hitTCP(t, dest, exits, i, func() {
				echoViaClient(t, "sing-box", "hysteria2", settings, dest, payload)
			})
			cliAddr := startClientProxy(t, "sing-box", "hysteria2", settings)
			hitUDP(t, udpDest, exits, i, func() {
				socksUDPRoundTrip(t, cliAddr, "cli", "clipw", udpDest, payload)
			})
		}
	})

	t.Run("sing-box/tuic", func(t *testing.T) {
		core := NewSingBox()
		defer core.Stop()
		exits := [3]*recordingExit{startRecordingExit(t), startRecordingExit(t), startRecordingExit(t)}
		port := freeUDPPort(t)
		startSplitCore(t, core, InboundSpec{
			ID: "in1", Core: "sing-box", Listen: "127.0.0.1", Port: port, Protocol: "tuic",
			CertPEM: certPEM, KeyPEM: keyPEM, StreamJSON: stream,
		}, users, exits)
		time.Sleep(150 * time.Millisecond)
		uuids := []string{vlessAlice, vlessBob, vlessCarol}
		passes := []string{"pwa", "pwb", "pwc"}
		for i := range uuids {
			settings := clientSettings("127.0.0.1", port, map[string]any{
				"uuid": uuids[i], "password": passes[i], "transport": "quic", "security": "tls",
				"sni": "localhost", "fingerprint": "chrome", "insecure": true,
			})
			hitTCP(t, dest, exits, i, func() {
				echoViaClient(t, "sing-box", "tuic", settings, dest, payload)
			})
			cliAddr := startClientProxy(t, "sing-box", "tuic", settings)
			hitUDP(t, udpDest, exits, i, func() {
				socksUDPRoundTrip(t, cliAddr, "cli", "clipw", udpDest, payload)
			})
		}
	})
}
