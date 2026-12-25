package httpapi

import (
	"fmt"
	"strconv"
	"strings"

	contractroute "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

type changeRulePriorityRequest struct {
	Source  ruleIndex `json:"source"`
	Target  ruleIndex `json:"target"`
	Operate string    `json:"operate"`
}

type ruleIndex struct {
	ID string `json:"id"`
}

func routeRuleListFromEntries(entries []store.RouteRuleEntry) contractroute.RuleList {
	items := make([]contractroute.RuleItem, 0, len(entries))
	for _, entry := range entries {
		rule := entry.Rule
		items = append(items, contractroute.RuleItem{ID: rule.ID, Target: rule.Target, Name: rule.Name, Disabled: rule.Disabled, Index: uint32(entry.Priority), Mode: rule.Mode, Resolver: rule.Resolver, RuleCount: uint32(len(rule.Rules))})
	}
	return contractroute.RuleList{Items: items}
}
func filterRouteListItems(items []contractroute.ListItem, query string) []contractroute.ListItem {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return items
	}
	out := make([]contractroute.ListItem, 0, len(items))
	for _, item := range items {
		if strings.Contains(strings.ToLower(item.Name), query) || strings.Contains(strings.ToLower(item.Type), query) || strings.Contains(strings.ToLower(item.Source), query) || strings.Contains(strings.ToLower(item.Preview), query) {
			out = append(out, item)
		}
	}
	return out
}
func filterRouteRuleEntries(entries []store.RouteRuleEntry, query string) []store.RouteRuleEntry {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return entries
	}
	out := make([]store.RouteRuleEntry, 0, len(entries))
	for _, entry := range entries {
		rule := entry.Rule
		if strings.Contains(strings.ToLower(rule.Name), query) || strings.Contains(strings.ToLower(rule.Mode), query) || strings.Contains(strings.ToLower(rule.Target.ID), query) || strings.Contains(strings.ToLower(rule.Resolver), query) {
			out = append(out, entry)
		}
	}
	return out
}
func validateRulePriorityOperate(value string) error {
	switch value {
	case "", "exchange", "insert_before", "insert_after":
		return nil
	default:
		return fmt.Errorf("unknown priority operate %q", value)
	}
}
func routeConfigFromStore(value store.RouteSettings) contractroute.Config {
	return contractroute.Config{Revision: value.Revision, DefaultMode: value.DefaultMode, DefaultTarget: value.DefaultTarget, DirectResolver: value.DirectResolver, ProxyResolver: value.ProxyResolver, ResolveLocally: value.ResolveLocally, UdpProxyFqdnStrategy: udpProxyFqdnStrategyToString(value.UDPProxyFQDN)}
}
func routeListConfigFromStore(value store.RouteListSettings) contractroute.ListConfig {
	return contractroute.ListConfig{Revision: value.Revision, RefreshInterval: strconv.FormatUint(value.RefreshInterval, 10), LastRefreshTime: strconv.FormatUint(value.LastRefreshTime, 10), Error: value.Error, HostIndexDisk: value.HostIndexDisk, MaxMindDBGeoIP: contractroute.MaxMindDBGeoIP{DownloadURL: value.MaxMindDBDownloadURL, Error: value.MaxMindDBError}}
}
func udpProxyFqdnStrategyToString(value int) string {
	switch value {
	case 1:
		return "resolve"
	case 2:
		return "skip_resolve"
	default:
		return "default"
	}
}
