// Package variant handles the tagged objects of the contracts: structs with a
// Type string and one pointer field per type, named by its JSON name.
package variant

import (
	"fmt"
	"reflect"
	"strings"
)

// Union describes the tagged object U.
type Union[U any] struct {
	name   string
	tag    int
	fields map[string]int
}

// Of inspects U once. The name identifies the object in errors. Fields other
// than Type that are no pointers do not select anything.
func Of[U any](name string) Union[U] {
	u := Union[U]{name: name, tag: -1, fields: make(map[string]int)}
	t := reflect.TypeFor[U]()
	for i := range t.NumField() {
		field := t.Field(i)
		if field.Name == "Type" {
			u.tag = i
		} else if field.Type.Kind() == reflect.Pointer {
			typ, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			u.fields[typ] = i
		}
	}
	if u.tag < 0 {
		panic(fmt.Sprintf("variant: %s has no Type field", t))
	}
	return u
}

// Active returns the pointer that the type selects. The others must be nil.
func (u Union[U]) Active(x U) (any, error) {
	v := reflect.ValueOf(x)
	typ := v.Field(u.tag).String()
	selected, ok := u.fields[typ]
	if !ok {
		return nil, fmt.Errorf("unknown %s type %q", u.name, typ)
	}
	if v.Field(selected).IsNil() {
		return nil, fmt.Errorf("%s %q is missing its %s object", u.name, typ, typ)
	}
	for other, i := range u.fields {
		if i != selected && !v.Field(i).IsNil() {
			return nil, fmt.Errorf("%s %q also has a %s object", u.name, typ, other)
		}
	}
	return v.Field(selected).Interface(), nil
}

// Pointer returns a pointer to value, or value itself if it is one. A nil
// pointer stands for an empty object.
func Pointer(value any) any {
	v := reflect.ValueOf(value)
	if v.Kind() != reflect.Pointer {
		pointer := reflect.New(v.Type())
		pointer.Elem().Set(v)
		return pointer.Interface()
	}
	if v.IsNil() {
		return reflect.New(v.Type().Elem()).Interface()
	}
	return value
}

// Make returns the object holding the pointer as typ. It panics on a pointer
// that U cannot hold, which is a programming error.
func (u Union[U]) Make(typ string, pointer any) (x U) {
	i, ok := u.fields[typ]
	if !ok {
		panic(fmt.Sprintf("variant: unknown %s type %q", u.name, typ))
	}
	out := reflect.ValueOf(&x).Elem()
	out.Field(u.tag).SetString(typ)
	// Names such as node.Simple convert to the type their field shares.
	out.Field(i).Set(reflect.ValueOf(pointer).Convert(out.Field(i).Type()))
	return x
}
