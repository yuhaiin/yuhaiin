package secret

import (
	"net/url"
	"reflect"
	"strconv"
	"strings"
)

// redactor copies a value with every secret replaced by a signed reference.
type redactor struct{ at position }

func (r redactor) child(part string) redactor { return redactor{r.at.child(part)} }

func (r redactor) value(v reflect.Value) (reflect.Value, error) {
	r.at = r.at.enter(v, v)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return v, nil
		}
		inner, err := r.value(v.Elem())
		if err != nil {
			return reflect.Value{}, err
		}
		return wrap(v.Type(), inner), nil
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		policy, _ := v.Interface().(FieldPolicy)
		for i := range v.NumField() {
			field := v.Type().Field(i)
			if !field.IsExported() {
				continue
			}
			var inner reflect.Value
			var err error
			if mode := secretMode(field, policy); mode != "" {
				inner, err = r.child(field.Name).secret(v.Field(i), mode)
			} else {
				inner, err = r.child(field.Name).value(v.Field(i))
			}
			if err != nil {
				return reflect.Value{}, err
			}
			out.Field(i).Set(inner)
		}
		return out, nil
	case reflect.Slice, reflect.Array:
		out := emptyLike(v)
		for i := range v.Len() {
			inner, err := r.child(strconv.Itoa(i)).value(v.Index(i))
			if err != nil {
				return reflect.Value{}, err
			}
			out.Index(i).Set(inner)
		}
		return out, nil
	case reflect.Map:
		out := emptyLike(v)
		for iter := v.MapRange(); iter.Next(); {
			inner, err := r.child(iter.Key().String()).value(iter.Value())
			if err != nil {
				return reflect.Value{}, err
			}
			out.SetMapIndex(iter.Key(), inner)
		}
		return out, nil
	default:
		return v, nil
	}
}

func (r redactor) secret(v reflect.Value, mode string) (reflect.Value, error) {
	if !secretHeld(v, mode) {
		return v, nil
	}
	switch {
	case mode == "urls":
		out := emptyLike(v)
		for i := range v.Len() {
			inner, err := r.child(strconv.Itoa(i)).secret(v.Index(i), "url")
			if err != nil {
				return reflect.Value{}, err
			}
			out.Index(i).Set(inner)
		}
		return out, nil
	case mode == "values" && v.Kind() == reflect.Map:
		out := emptyLike(v)
		for iter := v.MapRange(); iter.Next(); {
			inner, err := r.child(iter.Key().String()).secret(iter.Value(), "true")
			if err != nil {
				return reflect.Value{}, err
			}
			out.SetMapIndex(iter.Key(), inner)
		}
		return out, nil
	case v.Kind() == reflect.Pointer:
		inner, err := r.secret(v.Elem(), mode)
		if err != nil {
			return reflect.Value{}, err
		}
		return wrap(v.Type(), inner), nil
	}
	text, err := signedMarker(r.at)
	if err != nil {
		return reflect.Value{}, err
	}
	out := reflect.New(v.Type()).Elem()
	switch {
	case v.Kind() == reflect.String:
		out.SetString(text)
	case v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8:
		out.SetBytes([]byte(text))
	case v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.String:
		out = reflect.MakeSlice(v.Type(), 1, 1)
		out.Index(0).SetString(text)
	default:
		return reflect.Value{}, ErrSchema
	}
	return out, nil
}

func secretMode(field reflect.StructField, policy FieldPolicy) string {
	if policy != nil && policy.SecretField(field.Name) {
		return "true"
	}
	return field.Tag.Get("secret")
}

// Holds reports whether a value contains anything Redact would mask.
func Holds[T any](value T) bool {
	return mayHoldSecret(reflect.TypeOf(value)) && holds(reflect.ValueOf(value))
}

func holds(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		return !v.IsNil() && holds(v.Elem())
	case reflect.Struct:
		t := v.Type()
		var policy FieldPolicy
		if t.Implements(fieldPolicyType) {
			policy = v.Interface().(FieldPolicy)
		}
		for i := range v.NumField() {
			field := t.Field(i)
			if !field.IsExported() {
				continue
			}
			if mode := secretMode(field, policy); mode != "" {
				if secretHeld(v.Field(i), mode) {
					return true
				}
			} else if holds(v.Field(i)) {
				return true
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return false
		}
		for i := range v.Len() {
			if holds(v.Index(i)) {
				return true
			}
		}
	case reflect.Map:
		for iter := v.MapRange(); iter.Next(); {
			if holds(iter.Value()) {
				return true
			}
		}
	}
	return false
}

// secretHeld reports whether an annotated field currently has a secret in it.
func secretHeld(v reflect.Value, mode string) bool {
	for v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return false
		}
		v = v.Elem()
	}
	switch {
	case mode == "url" && v.Kind() == reflect.String:
		return secretURL(v.String())
	case mode == "urls" && v.Kind() == reflect.Slice:
		for i := range v.Len() {
			if secretURL(v.Index(i).String()) {
				return true
			}
		}
		return false
	case mode == "values" && v.Kind() == reflect.Map:
		for iter := v.MapRange(); iter.Next(); {
			if !emptySecret(iter.Value()) {
				return true
			}
		}
		return false
	}
	return !emptySecret(v)
}

func secretURL(value string) bool {
	u, err := url.Parse(value)
	if err != nil {
		return strings.ContainsAny(value, "?@#") || strings.Contains(value, "://")
	}
	return u.User != nil || u.RawQuery != "" || u.Fragment != ""
}

func emptySecret(value reflect.Value) bool {
	return value.IsZero() || (value.Kind() == reflect.Slice || value.Kind() == reflect.Map) && value.Len() == 0
}
