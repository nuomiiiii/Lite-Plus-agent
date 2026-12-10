package coreadapter

import (
	"fmt"
	"net/netip"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func reverseTag(id string) string { return "nodemgt-reverse-" + id }

func reverseHomeActive(rows []v2.ReverseForward) bool {
	for _, row := range rows {
		if row.InboundID == "" && row.Enabled {
			return true
		}
	}
	return false
}

func xrayReverseForwarding(rows []v2.ReverseForward, inboundTags map[string][]string) ([]map[string]any, []map[string]any, error) {
	var outbounds, rules []map[string]any
	for _, row := range rows {
		tag := reverseTag(row.ID)
		if row.InboundID != "" {
			tags := inboundTags[row.InboundID]
			if len(tags) == 0 {
				continue
			}
			if !row.Enabled {
				tag = "block"
			}
			rules = append(rules, reverseRoute(tags, tag))
			continue
		}
		if !row.Enabled {
			continue
		}
		address, err := netip.ParseAddr(row.Address)
		if err != nil || !address.Is4() || row.Port <= 0 || row.Port > 65535 || row.UUID == "" || row.SNI == "" || row.PublicKey == "" || row.Fingerprint == "" {
			return nil, nil, fmt.Errorf("invalid VLESS reverse dial settings for %s", row.ID)
		}
		ingress, egress := tag+"-in", tag+"-direct"
		outbounds = append(outbounds, map[string]any{
			"tag": tag + "-dial", "protocol": "vless",
			"settings": map[string]any{
				"address": row.Address, "port": row.Port, "id": row.UUID,
				"encryption": "none", "flow": row.Flow,
				"reverse": map[string]any{"tag": ingress},
			},
			"streamSettings": outboundStream("tcp", "reality", row.SNI, row.Fingerprint, "", "", "", "", row.PublicKey, row.ShortID, "", ""),
		}, map[string]any{
			"tag": egress, "protocol": "freedom",
			"settings": map[string]any{
				"domainStrategy": "ForceIPv4",
				"finalRules": []map[string]any{
					{"action": "block", "ip": []string{
						"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
						"172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3", "::/0",
					}},
					{"action": "allow", "network": "tcp,udp", "ip": []string{"0.0.0.0/0"}},
				},
			},
		})
		rules = append(rules, reverseRoute([]string{ingress}, egress))
	}
	return outbounds, rules, nil
}

func reverseRoute(inboundTags []string, outboundTag string) map[string]any {
	return map[string]any{"type": "field", "inboundTag": inboundTags, "outboundTag": outboundTag}
}
