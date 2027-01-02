package secret

import (
	"reflect"
	"strconv"
)

// merger applies a submitted value to the stored one.
type merger struct {
	manage, execute, security bool
	change                    *Change
	at                        position
}

func (m merger) child(part string) merger {
	m.at = m.at.child(part)
	return m
}

func oldValue(old reflect.Value, t reflect.Type) reflect.Value {
	if old.IsValid() && old.Type() == t {
		return old
	}
	return reflect.Zero(t)
}

func equal(a, b reflect.Value) bool { return reflect.DeepEqual(a.Interface(), b.Interface()) }

func (m merger) value(next, old reflect.Value) (reflect.Value, error) {
	if !next.IsValid() {
		return next, nil
	}
	old = oldValue(old, next.Type())
	m.at = m.at.enter(next, old)
	switch next.Kind() {
	case reflect.Pointer, reflect.Interface:
		if next.IsNil() {
			if next.Kind() == reflect.Pointer && !old.IsNil() {
				if err := m.removed(old.Elem()); err != nil {
					return reflect.Value{}, err
				}
			}
			return reflect.Zero(next.Type()), nil
		}
		var prior reflect.Value
		if !old.IsNil() {
			prior = old.Elem()
		}
		v, err := m.value(next.Elem(), prior)
		if err != nil {
			return reflect.Value{}, err
		}
		return wrap(next.Type(), v), nil
	case reflect.Struct:
		return m.fields(next, old)
	case reflect.Slice, reflect.Array:
		out := emptyLike(next)
		used := make([]bool, old.Len())
		for i := range next.Len() {
			prior := reflect.Value{}
			index := i
			if id := resourceKey(next.Index(i)); id != "" {
				index = -1
				for j := range old.Len() {
					if !used[j] && resourceKey(old.Index(j)) == id {
						index = j
						break
					}
				}
			}
			if index >= 0 && index < old.Len() {
				prior = old.Index(index)
				used[index] = true
			}
			v, err := m.child(strconv.Itoa(i)).value(next.Index(i), prior)
			if err != nil {
				return reflect.Value{}, err
			}
			out.Index(i).Set(v)
		}
		for i := range old.Len() {
			if !used[i] {
				if err := m.child(strconv.Itoa(i)).removed(old.Index(i)); err != nil {
					return reflect.Value{}, err
				}
			}
		}
		return out, nil
	case reflect.Map:
		out := emptyLike(next)
		for _, key := range next.MapKeys() {
			v, err := m.child(key.String()).value(next.MapIndex(key), old.MapIndex(key))
			if err != nil {
				return reflect.Value{}, err
			}
			out.SetMapIndex(key, v)
		}
		for _, key := range old.MapKeys() {
			if !next.MapIndex(key).IsValid() {
				if err := m.child(key.String()).removed(old.MapIndex(key)); err != nil {
					return reflect.Value{}, err
				}
			}
		}
		return out, nil
	default:
		return next, nil
	}
}

// removed authorizes dropping old, as if every field in it were cleared.
func (m merger) removed(old reflect.Value) error {
	_, err := m.value(reflect.Zero(old.Type()), old)
	return err
}

func (m merger) fields(next, old reflect.Value) (reflect.Value, error) {
	out := reflect.New(next.Type()).Elem()
	out.Set(next)
	policy, _ := next.Interface().(FieldPolicy)
	priorPolicy, _ := old.Interface().(FieldPolicy)
	for i := range next.NumField() {
		field := next.Type().Field(i)
		if !field.IsExported() {
			continue
		}
		mode := field.Tag.Get("secret")
		sensitive := policy != nil && policy.SecretField(field.Name)
		previousSensitive := priorPolicy != nil && priorPolicy.SecretField(field.Name)
		if sensitive || previousSensitive {
			mode = "true"
		}
		if previousSensitive && !sensitive && !old.Field(i).IsZero() {
			if isMarker(next.Field(i)) {
				return reflect.Value{}, ErrPreserved
			}
			if !m.manage {
				return reflect.Value{}, ErrManage
			}
		}
		child := m.child(field.Name)
		var v reflect.Value
		var err error
		if mode != "" {
			v, err = child.secret(next.Field(i), old.Field(i), mode)
		} else {
			v, err = child.value(next.Field(i), old.Field(i))
		}
		if err != nil {
			return reflect.Value{}, err
		}
		if privilege := field.Tag.Get("privilege"); privilege != "" && !equal(v, old.Field(i)) {
			if err := m.authorize(privilege, old); err != nil {
				return reflect.Value{}, err
			}
		}
		out.Field(i).Set(v)
	}
	return out, nil
}

// authorize checks and records a change to a field of owner that needs privilege.
func (m merger) authorize(privilege string, owner reflect.Value) error {
	switch privilege {
	case "system:execute":
		if !m.execute {
			return ErrExecute
		}
		m.change.Execute = true
	case "security:write":
		if !m.security {
			return ErrSecurity
		}
		m.change.Security = true
	case "secrets:manage", "secrets:bound":
		// Preserving a credential while redirecting it would disclose it to
		// whoever controls the new destination, without any secret permission.
		if privilege == "secrets:bound" && !holds(owner) {
			return nil
		}
		if !m.manage {
			return ErrManage
		}
		m.change.Secrets = true
	}
	return nil
}

func (m merger) secret(next, old reflect.Value, mode string) (reflect.Value, error) {
	old = oldValue(old, next.Type())
	result, err := m.secretValue(next, old, mode)
	if err == nil && !equal(result, old) && (secretHeld(result, mode) || secretHeld(old, mode)) {
		m.change.Secrets = true
	}
	return result, err
}

func (m merger) secretValue(next, old reflect.Value, mode string) (reflect.Value, error) {
	// Each URL has its own marker. A list of one would pass for a marker itself.
	if mode != "urls" && isMarker(next) {
		return m.resolve(next, old)
	}
	switch mode {
	case "urls":
		out := emptyLike(next)
		for i := range next.Len() {
			prior := reflect.Value{}
			if i < old.Len() {
				prior = old.Index(i)
			}
			v, err := m.child(strconv.Itoa(i)).secret(next.Index(i), prior, "url")
			if err != nil {
				return reflect.Value{}, err
			}
			out.Index(i).Set(v)
		}
		for i := next.Len(); i < old.Len() && !m.manage; i++ {
			if secretURL(old.Index(i).String()) {
				return reflect.Value{}, ErrManage
			}
		}
		return out, nil
	case "values":
		if next.Kind() != reflect.Map {
			return reflect.Value{}, ErrSchema
		}
		out := emptyLike(next)
		for _, key := range next.MapKeys() {
			v, err := m.child(key.String()).secret(next.MapIndex(key), old.MapIndex(key), "true")
			if err != nil {
				return reflect.Value{}, err
			}
			out.SetMapIndex(key, v)
		}
		if !m.manage {
			for _, key := range old.MapKeys() {
				if !next.MapIndex(key).IsValid() && !old.MapIndex(key).IsZero() {
					return reflect.Value{}, ErrManage
				}
			}
		}
		return out, nil
	}
	if next.Kind() == reflect.Pointer && !next.IsNil() {
		var prior reflect.Value
		if !old.IsNil() {
			prior = old.Elem()
		}
		v, err := m.secret(next.Elem(), prior, mode)
		if err != nil {
			return reflect.Value{}, err
		}
		return wrap(next.Type(), v), nil
	}
	if mode == "url" && !secretHeld(next, mode) && !secretHeld(old, mode) {
		return next, nil
	}
	// Resubmitting the stored plaintext is refused as well: accepting it would
	// let a caller without the permission test guesses of a secret.
	if !m.manage && (!equal(next, old) || !emptySecret(next)) {
		return reflect.Value{}, ErrManage
	}
	return clone(next), nil
}

// wrap puts v into a new pointer or interface of type t.
func wrap(t reflect.Type, v reflect.Value) reflect.Value {
	if t.Kind() == reflect.Interface {
		out := reflect.New(t).Elem()
		out.Set(v)
		return out
	}
	out := reflect.New(t.Elem())
	out.Elem().Set(v)
	return out
}

// emptyLike returns a container that can hold v's elements; nil stays nil.
func emptyLike(v reflect.Value) reflect.Value {
	switch {
	case v.Kind() == reflect.Array:
		return reflect.New(v.Type()).Elem()
	case v.IsNil():
		return reflect.Zero(v.Type())
	case v.Kind() == reflect.Map:
		return reflect.MakeMapWithSize(v.Type(), v.Len())
	default:
		return reflect.MakeSlice(v.Type(), v.Len(), v.Len())
	}
}

// clone copies a secret, which is text, bytes, a list of text or a pointer to one.
func clone(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			return wrap(v.Type(), clone(v.Elem()))
		}
	case reflect.Slice:
		out := emptyLike(v)
		reflect.Copy(out, v)
		return out
	}
	return v
}

// Match repeated objects by stable ID/name/public key, never another resource's
// array position. Discriminated protocol layers also retain their type.
func resourceKey(value reflect.Value) string {
	for value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return ""
		}
		value = value.Elem()
	}
	if value.Kind() != reflect.Struct {
		return ""
	}
	for _, name := range []string{"ID", "Name", "PublicKey"} {
		if field := value.FieldByName(name); field.IsValid() && field.Kind() == reflect.String && field.String() != "" {
			return name + ":" + field.String()
		}
	}
	if field := value.FieldByName("Type"); field.IsValid() && field.Kind() == reflect.String {
		return "type:" + field.String()
	}
	return ""
}
