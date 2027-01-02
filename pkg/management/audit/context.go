package audit

import (
	"context"
	"encoding/json/v2"
	"strconv"
)

type (
	auditKey      struct{}
	auditActorKey struct{}
	auditLoginKey struct{}
	auditLogKey   struct{}
)

// Info describes the request behind an event. Changes, PolicyRevision and
// Reason are filled in by the operation that records it.
type Info struct{ Source, Method, Path, Changes, PolicyRevision, Reason string }

// InfoFrom returns the request information in ctx.
func InfoFrom(ctx context.Context) Info {
	info, _ := ctx.Value(auditKey{}).(Info)
	return info
}

func WithInfo(ctx context.Context, info Info) context.Context {
	return context.WithValue(ctx, auditKey{}, info)
}

type auditActor struct{ credentialID, method string }

// WithActor names the credential that events in ctx are attributed to.
func WithActor(ctx context.Context, credentialID, method string) context.Context {
	return context.WithValue(ctx, auditActorKey{}, auditActor{credentialID, method})
}

// WithLoginMethod names how a request without a credential signs in.
func WithLoginMethod(ctx context.Context, method string) context.Context {
	return context.WithValue(ctx, auditLoginKey{}, method)
}

// WithLog lets Record wake the forwarder of log and count failures.
func WithLog(ctx context.Context, log *Log) context.Context {
	return context.WithValue(ctx, auditLogKey{}, log)
}

// WithChanges attaches the public state before and after a change.
func WithChanges(ctx context.Context, before, after any) (context.Context, error) {
	encoded, err := json.Marshal(struct {
		Before any `json:"before"`
		After  any `json:"after"`
	}{before, after})
	info := InfoFrom(ctx)
	info.Changes = string(encoded)
	// Extract only the public revision; never copy an arbitrary request body.
	revisionJSON, revisionErr := json.Marshal(after)
	if revisionErr == nil {
		var metadata struct {
			Revision uint64 `json:"revision"`
		}
		if json.Unmarshal(revisionJSON, &metadata) == nil && metadata.Revision > 0 {
			info.PolicyRevision = strconv.FormatUint(metadata.Revision, 10)
		}
	}
	return WithInfo(ctx, info), err
}
