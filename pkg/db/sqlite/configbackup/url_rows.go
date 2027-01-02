package configbackup

import (
	"errors"
	"slices"
)

var sourceURLTables = []string{"route_lists", "route_lists_v2", "route_registries", "settings_kv", "dns_resolvers", "resolvers_v2", "outbound_selectors", "node_monitoring_settings", "backup_settings"}

func ValidateSourceURLRow(table string, columns []string, values []any) error {
	if !slices.Contains(sourceURLTables, table) {
		return nil
	}
	text := func(column string) (string, error) {
		index := slices.Index(columns, column)
		if index < 0 {
			return "", errors.New("invalid configuration source schema")
		}
		switch value := values[index].(type) {
		case string:
			return value, nil
		case []byte:
			return string(value), nil
		default:
			return "", errors.New("invalid configuration source value")
		}
	}
	var document string
	switch table {
	case "route_registries":
		raw, err := text("url")
		if err != nil {
			return err
		}
		return SourceURL(raw)
	case "outbound_selectors":
		var err error
		document, err = text("policy_json")
		if err != nil {
			return err
		}
	case "settings_kv":
		section, err := text("section")
		if err != nil {
			return err
		}
		key, err := text("key")
		if err != nil {
			return err
		}
		if section != "route_extra" || key != "maxminddb_geoip" {
			return nil
		}
		document, err = text("value_json")
		if err != nil {
			return err
		}
	default:
		if table == "dns_resolvers" || table == "resolvers_v2" {
			host, err := text("host")
			if err != nil {
				return err
			}
			if err := SourceURL(host); err != nil {
				return err
			}
		}
		var err error
		document, err = text("data_json")
		if err != nil {
			return err
		}
	}
	return SourceDocument(document)
}
