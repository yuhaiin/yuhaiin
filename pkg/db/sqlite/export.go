package sqlite

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net/url"
	"slices"
	"strings"

	contractbackup "github.com/Asutorufa/yuhaiin/pkg/contract/backup"
	"github.com/Asutorufa/yuhaiin/pkg/contract/gateway"
	"github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/contract/subscription"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"
)

var ErrPrivateSourceURL = errors.New("configuration source URL may contain credentials; use an encrypted full recovery backup")

// configRow is one table row on its way into a configuration export.
type configRow struct {
	columns []string
	values  []any
}

func (r configRow) text(column string) (string, error) {
	if index := slices.Index(r.columns, column); index >= 0 {
		switch value := r.values[index].(type) {
		case string:
			return value, nil
		case []byte:
			return string(value), nil
		}
	}
	return "", errors.New("unexpected " + column + " column in export")
}

func (r configRow) set(column string, value any) error {
	index := slices.Index(r.columns, column)
	if index < 0 {
		return errors.New("missing " + column + " column in export")
	}
	r.values[index] = value
	return nil
}

func (r configRow) edit(column string, edit func(string) (string, error)) error {
	text, err := r.text(column)
	if err != nil {
		return err
	}
	if text, err = edit(text); err != nil {
		return err
	}
	return r.set(column, text)
}

// dropTransient removes process state that no export carries.
func (r configRow) dropTransient(table string) error {
	switch table {
	case "route_list_refresh":
		return r.set("last_error", "")
	case "route_lists_v2":
		return r.edit("data_json", withoutMember("errorMsgs"))
	case "settings_kv":
		section, err := r.text("section")
		if err != nil {
			return err
		}
		key, err := r.text("key")
		if err != nil {
			return err
		}
		if section == "route_extra" && (key == "refresh_config" || key == "maxminddb_geoip") {
			return r.edit("value_json", withoutMember("error"))
		}
	case "managed_certificates":
		// Renewal leases belong to the exporting process.
		return errors.Join(r.set("lease_owner", ""), r.set("lease_until", int64(0)))
	}
	return nil
}

// withoutMember drops a refresh error, which can quote a complete download
// URL, and leaves the other members of the document alone.
func withoutMember(name string) func(string) (string, error) {
	return func(raw string) (string, error) {
		var document map[string]jsontext.Value
		if err := json.Unmarshal([]byte(raw), &document); err != nil || document == nil {
			return "", errors.New("invalid route refresh configuration in export")
		}
		if _, ok := document[name]; !ok {
			return raw, nil
		}
		delete(document, name)
		encoded, err := json.Marshal(document, json.Deterministic(true))
		return string(encoded), err
	}
}

// strip removes credentials from the row of a shareable export. guarded
// reports that restoring the row needs a version that understands
// rejectWhenDisabled.
func (r configRow) strip(table string) (guarded bool, err error) {
	switch table {
	case "nodes_v2":
		err = stripEndpoint(r, func(n *node.Node) { n.Enabled = false })
	case "inbounds_v2":
		err = stripEndpoint(r, func(i *inbound.Inbound) { i.Enabled = false })
	case "gateway_configuration":
		err = r.edit("data_json", func(raw string) (string, error) {
			var text string
			text, guarded, err = stripGateways(raw)
			return text, err
		})
	case "share_feeds":
		// The restored feed keeps its selection and gets a new link when it is
		// reissued.
		err = r.edit("data_json", func(raw string) (string, error) {
			text, _, err := stripDocument(raw, func(*subscription.ShareFeed) {})
			return text, err
		})
	case "backup_settings":
		if err = r.checkSources(table); err == nil {
			err = r.edit("data_json", ConfigurationBackupSettings)
		}
	default:
		err = r.checkSources(table)
	}
	return guarded, err
}

// stripEndpoint disables an endpoint that lost a credential or a setting this
// version does not know, until someone completes it again.
func stripEndpoint[T any](r configRow, disable func(*T)) error {
	raw, err := r.text("data_json")
	if err != nil {
		return err
	}
	text, changed, err := stripDocument(raw, disable)
	if err != nil {
		return err
	}
	if changed {
		err = r.set("enabled", int64(0))
	}
	return errors.Join(err, r.set("data_json", text))
}

func stripDocument[T any](raw string, disable func(*T)) (string, bool, error) {
	document, state, err := decodeDocument[T](raw)
	if err != nil {
		return "", false, err
	}
	changed := secret.Strip(&document) || state == documentUnknown
	if !changed && state == documentCurrent {
		return raw, false, nil
	}
	if changed {
		disable(&document)
	}
	encoded, err := json.Marshal(document)
	return string(encoded), changed, err
}

// stripGateways removes header and query values, which can carry credentials,
// from gateway policies. A changed gateway and its changed rules stay disabled
// and reject traffic until an administrator restores the policy, so an altered
// access condition never takes effect.
func stripGateways(raw string) (text string, guarded bool, err error) {
	config, state, err := decodeDocument[gateway.Config](raw)
	if err != nil || config.Version != gateway.Version {
		return "", false, errors.New("unsupported gateway configuration in export")
	}
	changed := state != documentCurrent
	for i := range config.Gateways {
		g := &config.Gateways[i]
		modified := state == documentUnknown
		if stripGatewayAction(&g.Fallback) {
			modified = true
		}
		for j := range g.Policies {
			rule := &g.Policies[j]
			match, action := stripCondition(&rule.Match), stripGatewayAction(&rule.Action)
			if match || action {
				rule.Enabled, modified = false, true
			}
		}
		for j := range g.Filters {
			if filter := &g.Filters[j]; secret.Strip(filter) {
				filter.Enabled, modified = false, true
			}
		}
		if secret.Strip(&g.BackendPools) {
			modified = true
		}
		if modified {
			g.Enabled, g.RejectWhenDisabled, changed = false, true, true
		}
		guarded = guarded || g.RejectWhenDisabled
	}
	if !changed {
		return raw, guarded, nil
	}
	encoded, err := json.Marshal(config)
	return string(encoded), guarded, err
}

func stripGatewayAction(action *gateway.Action) bool {
	changed := secret.Strip(action)
	if changed && action.Location == "" && action.Type == "redirect" {
		// A redirect to only a query becomes empty. Keep a valid placeholder so
		// that the disabled policy stays editable.
		action.Location = "/"
	}
	return changed
}

func stripCondition(condition *gateway.Condition) bool {
	changed := false
	if (condition.Field == "header" || condition.Field == "query") && (len(condition.Values) > 0 || condition.Value != "") {
		condition.Values, condition.Value, changed = []string{"redacted"}, "", true
	}
	for i := range condition.All {
		changed = stripCondition(&condition.All[i]) || changed
	}
	for i := range condition.Any {
		changed = stripCondition(&condition.Any[i]) || changed
	}
	return condition.Not != nil && stripCondition(condition.Not) || changed
}

type documentState int

const (
	// documentCurrent has only members of this version's contract.
	documentCurrent documentState = iota
	// documentRetired also has settings that no longer have any effect.
	documentRetired
	// documentUnknown has members this version cannot interpret. They are
	// dropped, because they can hold a secret.
	documentUnknown
)

func decodeDocument[T any](raw string) (T, documentState, error) {
	var document, empty T
	strict := []json.Options{json.MatchCaseInsensitiveNames(true), json.RejectUnknownMembers(true)}
	err := json.Unmarshal([]byte(raw), &document, strict...)
	if err == nil {
		return document, documentCurrent, nil
	}
	// A decoding error can quote the document, so it is not passed on.
	invalid := errors.New("unsupported configuration document in export")
	document = empty
	if !errors.Is(err, json.ErrUnknownName) || json.Unmarshal([]byte(raw), &document, strict[0]) != nil {
		return empty, 0, invalid
	}
	var tree any
	if json.Unmarshal([]byte(raw), &tree) != nil {
		return empty, 0, invalid
	}
	if err := dropRetired(tree, "", 0); err != nil {
		return empty, 0, err
	}
	current, err := json.Marshal(tree)
	if err != nil {
		return empty, 0, invalid
	}
	var checked T
	if json.Unmarshal(current, &checked, strict...) != nil {
		return document, documentUnknown, nil
	}
	return document, documentRetired, nil
}

// dropRetired removes settings that earlier versions stored and that no longer
// have any effect, and members without a value. An endpoint that carries them
// still works, so they must not disable it.
func dropRetired(value any, parent string, depth int) error {
	if depth > 64 {
		return errors.New("configuration nesting exceeds export limit")
	}
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			if err := dropRetired(item, parent, depth+1); err != nil {
				return err
			}
		}
	case map[string]any:
		for key, child := range value {
			name := normalizeMember(key)
			if retiredMember(parent, name, child) {
				delete(value, key)
			} else if err := dropRetired(child, name, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func retiredMember(parent, name string, value any) bool {
	text, isText := value.(string)
	list, isList := value.([]any)
	if value == nil || isText && text == "" || isList && len(list) == 0 {
		return true
	}
	switch {
	case name == "pqmode":
		return isText && slices.Contains([]string{"prefer", "require"}, strings.ToLower(strings.TrimSpace(text)))
	case parent == "tlsauto" && name == "caalgorithm":
		return isText
	case parent == "ech" && name == "pq":
		_, ok := value.(bool)
		return ok
	case name == "revision" && slices.Contains([]string{"gateways", "policies", "backendpools", "filters"}, parent):
		_, ok := value.(float64)
		return ok
	case parent == "filters" && name == "gatewayid":
		return isText
	case parent == "tlsauto" && name == "cas":
		return isList && !slices.ContainsFunc(list, func(item any) bool { return !retiredCA(item) })
	}
	return false
}

// retiredCA reports whether an additional CA is complete without its key.
func retiredCA(value any) bool {
	members, ok := value.(map[string]any)
	for key, member := range members {
		text, isText := member.(string)
		switch normalizeMember(key) {
		case "id", "algorithm", "cacertbase64":
			ok = ok && isText
		default:
			ok = ok && isText && text == "" && normalizeMember(key) == "cakeybase64"
		}
	}
	return ok
}

func normalizeMember(name string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(name))
}

// ConfigurationBackupSettings removes transport credentials and destructive
// automation consent while preserving the remaining configuration fields.
func ConfigurationBackupSettings(data string) (string, error) {
	var options contractbackup.Option
	if err := json.Unmarshal([]byte(data), &options); err != nil {
		return "", errors.New("invalid configuration backup settings")
	}
	options.S3.AccessKey, options.S3.SecretKey, options.S3.Enabled = "", "", false
	if options.Recovery != nil {
		options.Recovery.Enabled, options.Recovery.AllowMaintenance = false, false
		if options.Recovery.LocalPoints != nil {
			options.Recovery.LocalPoints.Enabled = false
		}
	}
	encoded, err := json.Marshal(options)
	if err != nil {
		return "", errors.New("cannot encode configuration backup settings")
	}
	return string(encoded), nil
}

// checkSources refuses source URLs with a user, query or fragment. Removing
// those would change the resource and could silently weaken a routing or DNS
// policy.
func (r configRow) checkSources(table string) error {
	var documents []string
	switch table {
	case "route_registries":
		url, err := r.text("url")
		if err != nil {
			return err
		}
		return checkSourceURL(url)
	case "outbound_selectors":
		documents = []string{"policy_json"}
	case "settings_kv":
		section, err := r.text("section")
		if err != nil {
			return err
		}
		if key, err := r.text("key"); err != nil || section != "route_extra" || key != "maxminddb_geoip" {
			return err
		}
		documents = []string{"value_json"}
	case "dns_resolvers", "resolvers_v2":
		host, err := r.text("host")
		if err != nil {
			return err
		}
		if err := checkSourceURL(host); err != nil {
			return err
		}
		documents = []string{"data_json"}
	case "route_lists", "route_lists_v2", "node_monitoring_settings", "backup_settings":
		documents = []string{"data_json"}
	}
	for _, column := range documents {
		raw, err := r.text(column)
		if err != nil {
			return err
		}
		var document any
		if json.Unmarshal([]byte(raw), &document) != nil {
			return errors.New("invalid source document in configuration backup")
		}
		if err := checkSourceValue(document, ""); err != nil {
			return err
		}
	}
	return nil
}

func checkSourceValue(value any, field string) error {
	switch value := value.(type) {
	case map[string]any:
		for key, child := range value {
			if err := checkSourceValue(child, normalizeMember(key)); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range value {
			if err := checkSourceValue(child, field); err != nil {
				return err
			}
		}
	case string:
		if strings.Contains(value, "://") || slices.Contains([]string{"url", "urls", "downloadurl", "host"}, field) {
			return checkSourceURL(value)
		}
	}
	return nil
}

func checkSourceURL(raw string) error {
	if !strings.ContainsAny(raw, "?@#") {
		return nil
	}
	if strings.HasPrefix(raw, "//") {
		raw = "https:" + raw
	} else if !strings.Contains(raw, "://") {
		// DoH accepts an authority without a scheme and adds HTTPS itself.
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid source URL in configuration backup")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ErrPrivateSourceURL
	}
	return nil
}
