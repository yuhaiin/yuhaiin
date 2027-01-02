package secret

import (
	"net/url"
	"reflect"
	"strings"
)

// Strip removes everything private from the configuration that pointer refers
// to, so the result can leave the device in plain text. It reports whether it
// removed anything.
//
// Beyond the `secret` fields it clears the fields tagged `export:"omit"`, such
// as user names, which identify an account but stay visible in the editor. Any
// string that is a URL loses its user, query and fragment. A URL path can hold
// a token as well, but cannot be told apart from an ordinary path.
func Strip(pointer any) bool { return strip(reflect.ValueOf(pointer).Elem()) }

func strip(v reflect.Value) bool {
	changed := false
	switch v.Kind() {
	case reflect.Pointer:
		return !v.IsNil() && strip(v.Elem())
	case reflect.Interface:
		if v.IsNil() {
			return false
		}
		inner := reflect.New(v.Elem().Type()).Elem()
		inner.Set(v.Elem())
		if changed = strip(inner); changed {
			v.Set(inner)
		}
	case reflect.Struct:
		policy, _ := v.Interface().(FieldPolicy)
		for i := range v.NumField() {
			field := v.Type().Field(i)
			if !field.IsExported() {
				continue
			}
			mode := secretMode(field, policy)
			if mode == "" {
				mode = field.Tag.Get("export")
			}
			if stripField(v.Field(i), mode) {
				changed = true
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return false
		}
		for i := range v.Len() {
			if strip(v.Index(i)) {
				changed = true
			}
		}
	case reflect.Map:
		for _, key := range v.MapKeys() {
			inner := reflect.New(v.Type().Elem()).Elem()
			inner.Set(v.MapIndex(key))
			if strip(inner) {
				v.SetMapIndex(key, inner)
				changed = true
			}
		}
	case reflect.String:
		return strings.Contains(v.String(), "://") && stripURL(v)
	}
	return changed
}

func stripField(v reflect.Value, mode string) bool {
	switch mode {
	case "":
		return strip(v)
	case "url":
		return v.Kind() == reflect.String && stripURL(v)
	case "urls":
		changed := false
		for i := range v.Len() {
			if stripURL(v.Index(i)) {
				changed = true
			}
		}
		return changed
	}
	if emptySecret(v) {
		return false
	}
	v.SetZero()
	return true
}

func stripURL(v reflect.Value) bool {
	if !strings.ContainsAny(v.String(), "?@#") {
		return false
	}
	u, err := url.Parse(v.String())
	if err != nil || u.Scheme != "" && u.Host == "" {
		v.SetString("")
		return true
	}
	if u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" {
		return false
	}
	u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
	v.SetString(u.String())
	return true
}
