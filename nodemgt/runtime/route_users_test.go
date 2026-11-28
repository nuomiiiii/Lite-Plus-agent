package runtime

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nuomiiiii/lite-agent/nodemgt/coreadapter"
)

func TestSnapshotRouteJSONKeepsUserIDs(t *testing.T) {
	raw := []byte(`{
		"routes": [
			{"id":"r-a","name":"alice","priority":10,"enabled":true,"rule_json":"{\"inbound_id\":\"in1\",\"outbound_id\":\"exit-a\",\"user_ids\":[\"ua\"]}"},
			{"id":"r-all","name":"fallback","priority":100,"enabled":true,"rule_json":"{\"inbound_id\":\"in1\",\"outbound_id\":\"exit-c\"}"}
		]
	}`)
	var snap struct {
		Routes []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Priority int    `json:"priority"`
			RuleJSON string `json:"rule_json"`
			Enabled  bool   `json:"enabled"`
		} `json:"routes"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	var rts []coreadapter.RouteSpec
	for _, row := range snap.Routes {
		rts = append(rts, coreadapter.RouteSpec{
			ID: row.ID, Name: row.Name, Priority: row.Priority, RuleJSON: row.RuleJSON, Enabled: row.Enabled,
		})
	}
	if len(rts) != 2 {
		t.Fatalf("routes=%d", len(rts))
	}
	if !strings.Contains(rts[0].RuleJSON, `"user_ids"`) || !strings.Contains(rts[0].RuleJSON, `"ua"`) {
		t.Fatalf("user route lost: %s", rts[0].RuleJSON)
	}
	if strings.Contains(rts[1].RuleJSON, `"user_ids"`) {
		t.Fatalf("catch-all gained user_ids: %s", rts[1].RuleJSON)
	}
}
