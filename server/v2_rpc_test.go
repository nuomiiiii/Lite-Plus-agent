package server

import (
	"errors"
	"testing"
)

func TestParseV2ResponseRejectsInvalidJSON(t *testing.T) {
	_, err := parseV2Response([]byte("<!DOCTYPE html><html></html>"))
	if err == nil {
		t.Fatal("expected invalid v2 response error")
	}
}

func TestParseV2ResponseRejectsWrongVersion(t *testing.T) {
	_, err := parseV2Response([]byte(`{"jsonrpc":"1.0","id":"x","result":{}}`))
	if err == nil {
		t.Fatal("expected invalid v2 version error")
	}
}

func TestNetworkErrorsAreNotJSONParseOrHTTPStatus(t *testing.T) {
	err := errors.New("dial tcp: lookup example.com: no such host")
	if isHTTPStatus(err, 404) {
		t.Fatal("network errors must not be treated as HTTP status errors")
	}
	_, parseErr := parseV2Response([]byte("not json"))
	if parseErr == nil {
		t.Fatal("invalid JSON must fail parseV2Response")
	}
}

func TestHTTPStatusClassification(t *testing.T) {
	err := &httpStatusError{StatusCode: 404, Status: "404 Not Found"}
	if !isHTTPStatus(err, 404) {
		t.Fatal("expected 404 HTTP status")
	}
	if isHTTPStatus(err, 500) {
		t.Fatal("404 should not match 500")
	}
}

func TestHTTPStatusPermanentUsageRejection(t *testing.T) {
	permanent := []*httpStatusError{
		{StatusCode: 400, Body: `{"jsonrpc":"2.0","id":"nodemgt.usage","error":{"code":-32602,"message":"invalid nodemgt usage"}}`},
		{StatusCode: 400, Body: `{"jsonrpc":"2.0","id":"nodemgt.usage","error":{"code":-32000,"message":"failed to record nodemgt usage","data":"nodemgt: node mismatch"}}`},
		{StatusCode: 400, Body: `{"jsonrpc":"2.0","id":"nodemgt.usage","error":{"code":-32000,"message":"failed to record nodemgt usage","data":"nodemgt: not found"}}`},
		{StatusCode: 400, Body: `{"jsonrpc":"2.0","id":"nodemgt.usage","error":{"code":-32000,"message":"failed to record nodemgt usage","data":"nodemgt: invalid: user required"}}`},
	}
	for _, err := range permanent {
		if !err.PermanentUsageRejection() {
			t.Fatalf("expected permanent rejection for %+v", err)
		}
	}

	retryable := []*httpStatusError{
		{StatusCode: 400, Body: `{"jsonrpc":"2.0","id":"nodemgt.usage","error":{"code":-32000,"message":"failed to record nodemgt usage","data":"database is locked"}}`},
		{StatusCode: 400, Body: `<html>400 Bad Request</html>`},
		{StatusCode: 401},
		{StatusCode: 403},
		{StatusCode: 404},
		{StatusCode: 408},
		{StatusCode: 429},
		{StatusCode: 500},
		{StatusCode: 502},
		{StatusCode: 503},
		{StatusCode: 504},
	}
	for _, err := range retryable {
		if err.PermanentUsageRejection() {
			t.Fatalf("expected retryable error for %+v", err)
		}
	}
}
