package runtime

import (
	"context"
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

func (r *Runtime) probeOutboundAcrossCores(ctx context.Context, coreName, tag string) (int64, int, error) {
	want := strings.ToLower(strings.TrimSpace(coreName))
	if want != "" {
		for _, core := range r.cores {
			if !strings.EqualFold(core.Name(), want) {
				continue
			}
			prober, ok := core.(coreadapter.OutboundProber)
			if !ok {
				return 0, 0, fmt.Errorf("core %q does not support outbound probing", core.Name())
			}
			return prober.ProbeOutbound(ctx, tag)
		}
		return 0, 0, fmt.Errorf("core %q not available", want)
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
		msg := strings.ToLower(err.Error())
		if lastErr == nil || (!strings.Contains(msg, "not found") && !strings.Contains(msg, "not running")) {
			lastLatency, lastCode, lastErr = lat, code, err
		}
	}
	return lastLatency, lastCode, lastErr
}
