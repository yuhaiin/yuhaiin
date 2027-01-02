// Package clone copies configuration values.
package clone

import "reflect"

// Deep returns a copy of v that shares no exported slice, map or pointer with
// it. Unexported fields, such as the location of a time.Time, and the contents
// of interfaces are copied as they are. v must not contain cycles.
func Deep[T any](v T) T {
	detach(reflect.ValueOf(&v).Elem())
	return v
}

// detach replaces everything v refers to with copies. v must be settable.
func detach(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		target := reflect.New(v.Type().Elem())
		target.Elem().Set(v.Elem())
		detach(target.Elem())
		v.Set(target)
	case reflect.Slice:
		if v.IsNil() {
			return
		}
		items := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(items, v)
		if !plain(v.Type().Elem().Kind()) {
			for i := range items.Len() {
				detach(items.Index(i))
			}
		}
		v.Set(items)
	case reflect.Map:
		if v.IsNil() {
			return
		}
		entries := reflect.MakeMapWithSize(v.Type(), v.Len())
		for iter := v.MapRange(); iter.Next(); {
			value := reflect.New(v.Type().Elem()).Elem()
			value.Set(iter.Value())
			detach(value)
			entries.SetMapIndex(iter.Key(), value)
		}
		v.Set(entries)
	case reflect.Array:
		if !plain(v.Type().Elem().Kind()) {
			for i := range v.Len() {
				detach(v.Index(i))
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if field := v.Field(i); field.CanSet() {
				detach(field)
			}
		}
	}
}

func plain(kind reflect.Kind) bool {
	return kind < reflect.Array || kind == reflect.String
}
