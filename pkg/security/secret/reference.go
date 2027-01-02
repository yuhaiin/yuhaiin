package secret

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

// References contain an opaque keyed revision and a signed source path.
// The revision is not a public hash of a password or private configuration.
// They bind opaque preservation to one resource and permit authorized reordering
// without accidentally attaching another protocol layer's password/private key.
var referenceKey atomic.Pointer[[32]byte]

func init() {
	var key [32]byte
	_, _ = rand.Read(key[:])
	referenceKey.Store(&key)
}

// SetReferenceKey installs a key derived from a persistent secret, so forms
// loaded before a restart can still be saved. Without it references are valid
// only within this process.
//
// The secret also authenticates other values, some of which anyone can request.
// HKDF uses it as a message and never as an HMAC key, so none of those values
// reveals a part of the derived key.
func SetReferenceKey(secret []byte) error {
	if len(secret) < 16 {
		return errors.New("secret reference key is too short")
	}
	key, err := hkdf.Key(sha256.New, secret, nil, "yuhaiin secret references v1", 32)
	if err != nil {
		return err
	}
	referenceKey.Store((*[32]byte)(key))
	return nil
}

func sign(domain string, data []byte) []byte {
	mac := hmac.New(sha256.New, referenceKey.Load()[:])
	_, _ = mac.Write([]byte(domain + "\x00"))
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

type reference struct {
	Resource string   `json:"r"`
	Snapshot string   `json:"s"`
	Path     []string `json:"p"`
}

// resourceReference is the resource that references are bound to: the one being
// redacted, or the stored one being merged.
type resourceReference struct {
	resource, snapshot string
	value              reflect.Value
}
type resourceIdentity interface{ SecretResourceID() string }

func stableResource(value reflect.Value) (string, bool) {
	if value.Kind() != reflect.Struct {
		return "", false
	}
	if named, ok := value.Interface().(resourceIdentity); ok {
		return named.SecretResourceID(), true
	}
	if id := value.FieldByName("ID"); id.IsValid() && id.Kind() == reflect.String {
		return id.String(), true
	}
	return "", false
}

// position is where a traversal stands within the innermost resource.
type position struct {
	resource *resourceReference
	path     []string
}

// enter starts a new resource at value, unless value belongs to the current one.
// stored is the version of it that references are bound to.
func (p position) enter(value, stored reflect.Value) position {
	if value.Kind() != reflect.Struct {
		return p
	}
	id, boundary := stableResource(value)
	if p.resource != nil && !boundary {
		return p
	}
	return position{resource: &resourceReference{resource: value.Type().PkgPath() + "/" + value.Type().String() + ":" + id, value: stored}}
}

func (p position) child(part string) position {
	// The full slice expression makes append copy once into a fresh array, so
	// sibling fields never share a backing array (Clone+append copied twice).
	p.path = append(p.path[:len(p.path):len(p.path)], part)
	return p
}

func signedMarker(p position) (string, error) {
	if p.resource == nil {
		return "", ErrSchema
	}
	snapshot, err := p.resource.revision()
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(reference{Resource: p.resource.resource, Snapshot: snapshot, Path: p.path})
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(encoded)
	return Preserved + "." + payload + "." + base64.RawURLEncoding.EncodeToString(sign("secret-reference", []byte(payload))), nil
}

func markerText(value reflect.Value) (string, bool) {
	for value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return "", false
		}
		value = value.Elem()
	}
	var text string
	switch value.Kind() {
	case reflect.String:
		text = value.String()
	case reflect.Slice:
		if value.Type().Elem().Kind() == reflect.Uint8 {
			text = string(value.Bytes())
		} else if value.Type().Elem().Kind() == reflect.String && value.Len() == 1 {
			text = value.Index(0).String()
		}
	}
	return text, text == Preserved || strings.HasPrefix(text, Preserved+".")
}

func isMarker(value reflect.Value) bool { _, ok := markerText(value); return ok }

func (m merger) resolve(next, old reflect.Value) (reflect.Value, error) {
	text, _ := markerText(next)
	if text == Preserved {
		if emptySecret(old) {
			return reflect.Value{}, ErrPreserved
		}
		return clone(old), nil
	}
	if len(text) > 16384 || m.at.resource == nil {
		return reflect.Value{}, ErrPreserved
	}
	payload, signature, ok := strings.CutLast(strings.TrimPrefix(text, Preserved+"."), ".")
	if !ok {
		return reflect.Value{}, ErrPreserved
	}
	provided, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return reflect.Value{}, ErrPreserved
	}
	if !hmac.Equal(provided, sign("secret-reference", []byte(payload))) {
		return reflect.Value{}, ErrPreserved
	}
	encoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return reflect.Value{}, ErrPreserved
	}
	var r reference
	snapshot, snapshotErr := m.at.resource.revision()
	if snapshotErr != nil || json.Unmarshal(encoded, &r, json.RejectUnknownMembers(true)) != nil || len(r.Path) > 256 || r.Resource != m.at.resource.resource || r.Snapshot != snapshot {
		return reflect.Value{}, ErrPreserved
	}
	if !m.manage && !slices.Equal(r.Path, m.at.path) {
		return reflect.Value{}, ErrManage
	}
	value := m.at.resource.value
	for _, part := range r.Path {
		for value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface {
			if value.IsNil() {
				return reflect.Value{}, ErrPreserved
			}
			value = value.Elem()
		}
		switch value.Kind() {
		case reflect.Struct:
			field, ok := value.Type().FieldByName(part)
			if !ok || !field.IsExported() {
				return reflect.Value{}, ErrPreserved
			}
			value = value.FieldByIndex(field.Index)
		case reflect.Slice, reflect.Array:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= value.Len() {
				return reflect.Value{}, ErrPreserved
			}
			value = value.Index(i)
		case reflect.Map:
			if value.Type().Key().Kind() != reflect.String {
				return reflect.Value{}, ErrPreserved
			}
			key := reflect.New(value.Type().Key()).Elem()
			key.SetString(part)
			value = value.MapIndex(key)
			if !value.IsValid() {
				return reflect.Value{}, ErrPreserved
			}
		default:
			return reflect.Value{}, ErrPreserved
		}
	}
	if value.Type() != next.Type() || value.IsZero() {
		return reflect.Value{}, ErrPreserved
	}
	return clone(value), nil
}

func (r *resourceReference) revision() (string, error) {
	if r.snapshot != "" {
		return r.snapshot, nil
	}
	encoded, err := json.Marshal(r.value.Interface(), json.Deterministic(true))
	if err != nil {
		return "", err
	}
	r.snapshot = base64.RawURLEncoding.EncodeToString(sign("secret-snapshot", encoded)[:16])
	return r.snapshot, nil
}
