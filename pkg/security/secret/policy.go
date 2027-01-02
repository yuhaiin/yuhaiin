// Package secret carries optional management capabilities and preserves masked
// configuration fields. It has no authentication store or forwarding hook.
package secret

import (
	"context"
	"errors"
	"reflect"
)

const Preserved = "__yuhaiin_secret_preserved_v1__"

var (
	ErrManage = errors.New("changing a secret requires secrets:manage")
	// ErrPreserved means a masked secret in a submitted configuration could
	// not be matched to the stored value. References are bound to the stored
	// resource, so this happens when it changed after the editor loaded it.
	ErrPreserved = errors.New("the form is out of date: a hidden secret could not be matched to the saved configuration " +
		"because the configuration changed after it was loaded; reload it and save again")
	ErrSecurity      = errors.New("changing management security requires security:write")
	ErrExecute       = errors.New("changing executable configuration requires system:execute")
	ErrAuthorization = errors.New("configuration authorization changed")
	ErrAudit         = errors.New("durable sensitive change authorization could not be recorded")
	ErrSchema        = errors.New("unsupported secret field schema")
	ErrRetrieval     = errors.New("retrieving raw data that may contain secrets requires secrets:read")
)

type Change struct {
	Resource string `json:"resource"`
	Secrets  bool   `json:"secrets"`
	Execute  bool   `json:"execute"`
	Security bool   `json:"security"`
}

type Capabilities struct {
	Manage, Reveal, Execute, Security bool
	Revalidate                        func(context.Context) (Capabilities, error)
	BeforeChange                      func(context.Context, Change) error
	// AuthorizeRetrieval re-checks secrets:read and records the audited
	// retrieval of raw data, such as logs, that redaction cannot protect.
	AuthorizeRetrieval func(context.Context, string) error
}

type capabilityKey struct{}

// Absence means the optional management identity module is not installed.
func WithCapabilities(ctx context.Context, capabilities Capabilities) context.Context {
	return context.WithValue(ctx, capabilityKey{}, capabilities)
}
func FromContext(ctx context.Context) (Capabilities, bool) {
	c, ok := ctx.Value(capabilityKey{}).(Capabilities)
	return c, ok
}

// AuthorizeRetrieval authorizes reading raw data named by resource. Without
// the management identity module (local management) nothing is checked, as
// for every other management capability. With it, the request principal must
// hold secrets:read, and the retrieval is audited before any data is read.
func AuthorizeRetrieval(ctx context.Context, resource string) error {
	c, managed := FromContext(ctx)
	if !managed {
		return nil
	}
	if c.AuthorizeRetrieval == nil {
		return ErrRetrieval
	}
	if err := c.AuthorizeRetrieval(ctx, resource); err != nil {
		if errors.Is(err, ErrAudit) {
			return err
		}
		return errors.Join(ErrRetrieval, err)
	}
	return nil
}

// current returns the capabilities the caller still holds.
func (c Capabilities) current(ctx context.Context) (Capabilities, error) {
	if c.Revalidate == nil {
		return c, nil
	}
	now, err := c.Revalidate(ctx)
	if err != nil {
		return c, ErrAuthorization
	}
	c.Manage = c.Manage && now.Manage
	c.Execute = c.Execute && now.Execute
	c.Security = c.Security && now.Security
	return c, nil
}

func (c Capabilities) record(ctx context.Context, change Change) error {
	if c.BeforeChange != nil && (change.Secrets || change.Execute || change.Security) && c.BeforeChange(ctx, change) != nil {
		return ErrAudit
	}
	return nil
}

// AuthorizeChange applies Merge's secret authorization to a change only the
// owning resource can detect, such as one that spans a reference between objects.
func AuthorizeChange(ctx context.Context, resource string) error {
	c, managed := FromContext(ctx)
	if !managed {
		return nil
	}
	c, err := c.current(ctx)
	if err != nil {
		return err
	}
	if !c.Manage {
		return ErrManage
	}
	return c.record(ctx, Change{Resource: resource, Secrets: true})
}

// FieldPolicy supports fields whose sensitivity depends on a typed discriminator,
// such as an Authorization header matcher. Implementations return no values.
type FieldPolicy interface{ SecretField(string) bool }

// Redact clones before replacing annotated fields, so a read cannot change a
// shared live configuration. Marker strings/bytes survive ordinary JSON editors.
func Redact[T any](value T) (T, error) {
	// Telemetry and counters are polled continuously and hold no secrets.
	// Callers only serialize the result, so returning the value is safe.
	if !mayHoldSecret(reflect.TypeOf(value)) {
		return value, nil
	}
	v, err := redactor{}.value(reflect.ValueOf(value))
	if err != nil {
		var zero T
		return zero, err
	}
	return v.Interface().(T), nil
}

// Retain returns a stored resource whose fields a controller may copy into the
// submitted one before Merge. A managed caller gets references that Merge
// resolves, so keeping a secret does not require the authority to set it.
func Retain[T any](ctx context.Context, stored T) (T, error) {
	if _, managed := FromContext(ctx); !managed {
		return stored, nil
	}
	return Redact(stored)
}

// Merge resolves markers only within the existing resource. Unmanaged callers
// retain local deployment semantics. Changes to annotated fields need explicit
// capabilities; the input and previously published value remain untouched.
// Call it once per write, where the previous value cannot change before the
// result is stored: its result holds plaintext that a second call would reject.
func Merge[T any](ctx context.Context, next, previous T) (T, error) {
	c, managed := FromContext(ctx)
	if !managed {
		return next, nil
	}
	var zero T
	c, err := c.current(ctx)
	if err != nil {
		return zero, err
	}
	m := merger{manage: c.Manage, execute: c.Execute, security: c.Security, change: &Change{Resource: reflect.TypeFor[T]().String()}}
	root := reflect.ValueOf(next)
	for (root.Kind() == reflect.Pointer || root.Kind() == reflect.Interface) && !root.IsNil() {
		root = root.Elem()
	}
	if id, ok := stableResource(root); ok {
		m.change.Resource += ":" + id
	}
	v, err := m.value(reflect.ValueOf(next), reflect.ValueOf(previous))
	if err != nil {
		return zero, err
	}
	if err := c.record(ctx, *m.change); err != nil {
		return zero, err
	}
	if !v.IsValid() {
		return next, nil
	}
	return v.Interface().(T), nil
}
