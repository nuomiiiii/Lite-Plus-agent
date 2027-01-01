package terminal

import (
	"errors"
	"net"
	"time"

	"github.com/gorilla/websocket"
)

const (
	remoteOutputQueueSize  = 32
	remotePongWriteTimeout = 5 * time.Second
	remotePingInterval     = 30 * time.Second
	remoteReadTimeout      = 90 * time.Second
)

func startRemoteKeepalivePing(conn *websocket.Conn, done <-chan struct{}) {
	if conn == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(remotePingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(remotePongWriteTimeout))
				if ignoreRemoteKeepaliveWriteError(err) != nil {
					return
				}
			}
		}
	}()
}

func attachRemotePingHandler(conn *websocket.Conn) {
	if conn == nil {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(remoteReadTimeout))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(remoteReadTimeout))
	})
	conn.SetPingHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(remoteReadTimeout))
		err := conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(remotePongWriteTimeout))
		return ignoreRemoteKeepaliveWriteError(err)
	})
}

func ignoreRemoteKeepaliveWriteError(err error) error {
	if err == nil || errors.Is(err, websocket.ErrCloseSent) {
		return nil
	}
	var netErr net.Error
	if errors.As(err, &netErr) && (netErr.Timeout() || netErr.Temporary()) {
		return nil
	}
	return err
}

func enqueueRemoteOutput(output chan []byte, chunk []byte, done <-chan struct{}) bool {
	if len(chunk) == 0 {
		return true
	}
	select {
	case <-done:
		return false
	case output <- chunk:
		return true
	default:
	}
	select {
	case <-done:
		return false
	case <-output:
	default:
	}
	select {
	case <-done:
		return false
	case output <- chunk:
		return true
	default:
		return true
	}
}
