package runtime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nuomiiiii/lite-agent/nodemgt/coreadapter"
	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

const (
	defaultControlProbeTimeout = 8 * time.Second
	minControlProbeTimeout     = 1 * time.Second
	maxControlProbeTimeout     = 10 * time.Second
	maxConcurrentControlProbes = 16
)

var controlProbeSem = make(chan struct{}, maxConcurrentControlProbes)

func (r *Runtime) handleTestOutbound(opID, eventID, coreName, tag string, timeoutMS int) {
	if r == nil || r.result == nil {
		return
	}
	send := func(status, errMsg string, latencyMS int64, statusCode int) {
		r.result(v2.MethodNodemgtControlResult, map[string]any{
			"operation_id": opID,
			"status":       status,
			"error":        errMsg,
			"latency_ms":   latencyMS,
			"status_code":  statusCode,
			"event_id":     eventID,
		})
	}

	tag = strings.TrimSpace(tag)
	if tag == "" {
		send("failed", "outbound tag is required", 0, 0)
		return
	}

	select {
	case controlProbeSem <- struct{}{}:
		defer func() { <-controlProbeSem }()
	default:
		send("failed", "too many concurrent connectivity tests", 0, 0)
		return
	}

	timeout := defaultControlProbeTimeout
	if timeoutMS > 0 {
		timeout = time.Duration(timeoutMS) * time.Millisecond
		if timeout < minControlProbeTimeout {
			timeout = minControlProbeTimeout
		}
		if timeout > maxControlProbeTimeout {
			timeout = maxControlProbeTimeout
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	latencyMS, statusCode, err := r.probeOutboundAcrossCores(ctx, coreName, tag)
	if err != nil {
		send("failed", err.Error(), latencyMS, statusCode)
		return
	}
	send("applied", "", latencyMS, statusCode)
}

func isProbeCoreMissErr(err error) bool {
	return errors.Is(err, coreadapter.ErrCoreNotRunning) || errors.Is(err, coreadapter.ErrOutboundNotFound)
}

func probeFallbackCores(ctx context.Context, tag string, probers []coreadapter.OutboundProber, prefErr error) (int64, int, error) {
	for _, prober := range probers {
		lat, code, err := prober.ProbeOutbound(ctx, tag)
		if err == nil {
			return lat, code, nil
		}
		if !isProbeCoreMissErr(err) {
			return lat, code, err
		}
	}
	return 0, 0, prefErr
}

func (r *Runtime) probeOutboundAcrossCores(ctx context.Context, coreName, tag string) (int64, int, error) {
	want := strings.ToLower(strings.TrimSpace(coreName))
	if want != "" {
		var (
			prefCore        coreadapter.Core
			prefProber      coreadapter.OutboundProber
			fallbackProbers []coreadapter.OutboundProber
		)
		for _, core := range r.cores {
			if strings.EqualFold(core.Name(), want) {
				prefCore = core
				if p, ok := core.(coreadapter.OutboundProber); ok {
					prefProber = p
				}
				continue
			}
			if prober, ok := core.(coreadapter.OutboundProber); ok && core.LiveInbounds() {
				fallbackProbers = append(fallbackProbers, prober)
			}
		}
		if prefCore == nil {
			return 0, 0, fmt.Errorf("core %q not available", want)
		}
		if prefProber == nil {
			return 0, 0, fmt.Errorf("core %q does not support outbound probing", prefCore.Name())
		}
		if prefCore.LiveInbounds() || len(fallbackProbers) == 0 {
			lat, code, err := prefProber.ProbeOutbound(ctx, tag)
			if err == nil || len(fallbackProbers) == 0 || !isProbeCoreMissErr(err) {
				return lat, code, err
			}
			return probeFallbackCores(ctx, tag, fallbackProbers, err)
		}

		// Preferred core has no live inbounds, but another core on this node is live.
		// Dual-core outbounds (e.g. shadowsocks/vless/vmess/trojan/socks/http) are loaded
		// into every core, so probe live fallback cores before reporting core stopped.
		prefErr := fmt.Errorf("%s %w", prefCore.Name(), coreadapter.ErrCoreNotRunning)
		return probeFallbackCores(ctx, tag, fallbackProbers, prefErr)
	}

	var liveProbers []coreadapter.OutboundProber
	var anyProber bool
	for _, core := range r.cores {
		prober, ok := core.(coreadapter.OutboundProber)
		if !ok {
			continue
		}
		anyProber = true
		if core.LiveInbounds() {
			liveProbers = append(liveProbers, prober)
		}
	}
	if !anyProber {
		return 0, 0, fmt.Errorf("no core supports outbound probing")
	}
	if len(liveProbers) == 0 {
		return 0, 0, fmt.Errorf("no proxy core is running")
	}

	var (
		lastLatency int64
		lastCode    int
		lastErr     error
	)
	for _, prober := range liveProbers {
		lat, code, err := prober.ProbeOutbound(ctx, tag)
		if err == nil {
			return lat, code, nil
		}
		if lastErr == nil || !isProbeCoreMissErr(err) {
			lastLatency, lastCode, lastErr = lat, code, err
		}
	}
	return lastLatency, lastCode, lastErr
}
