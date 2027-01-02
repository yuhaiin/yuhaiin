package recovery

import (
	"context"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"

	inboundcontract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	nodecontract "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqldb"
	"github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/nebula"
	"github.com/Asutorufa/yuhaiin/pkg/store"
	backupstore "github.com/Asutorufa/yuhaiin/pkg/store/backup"
)

// A saved node/listener may intentionally use a file in an old copy. Preserve
// such copies, including aliases and Nebula's inline file references. This is a
// bounded startup/maintenance read, never a forwarding operation or new store.
func pinConfiguredPoints(ctx context.Context, directory string, pins map[string]bool) error {
	reader, err := sqlite.OpenLiveReader(ctx, filepath.Join(directory, "state.db"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer reader.Close()
	db := sqldb.Single(reader)
	workingDirectory := directory
	inputs, err := backupstore.LoadRecoveryRuntime(ctx, db)
	if err != nil {
		return err
	}
	if inputs != nil {
		workingDirectory = inputs.WorkingDirectory
	}
	mark := func(value string) {
		for _, prefix := range []string{pointPrefix, pruningPrefix} {
			remaining := value
			for {
				_, rest, found := strings.Cut(remaining, prefix)
				if !found {
					break
				}
				if len(rest) >= 36 && validPointID(rest[:36]) {
					pins[rest[:36]] = true
				}
				remaining = rest
			}
		}
	}

	markPath := func(value string) {
		if value == "" {
			return
		}
		mark(value)
		if !filepath.IsAbs(value) {
			value = filepath.Join(workingDirectory, value)
		}
		if resolved, err := filepath.EvalSymlinks(value); err == nil {
			mark(resolved)
		}
	}
	if inputs != nil {
		markPath(inputs.WorkingDirectory)
		markPath(inputs.CertificateFile)
		markPath(inputs.KeyFile)
		markPath(inputs.ExternalWebDirectory)
	}
	document := func(value any) error {
		// Any string can hold such a path, not only the known references.
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		mark(string(data))
		return eachFileReference(ctx, value, func(_, path string) error {
			markPath(path)
			return nil
		})
	}
	unsupported := func(resource store.UnsupportedResource) error { return document(resource.Document) }
	if err := store.NewNodeStore(db).RangeForRecovery(ctx, func(node nodecontract.Node) error {
		if err := document(node); err != nil {
			return err
		}
		return eachProtocol(node.Chain, func(protocol nodecontract.Protocol) error {
			if protocol.Nebula == nil {
				return nil
			}
			files, err := nebula.RecoveryFiles(*protocol.Nebula)
			for _, name := range files {
				markPath(name)
			}
			return err
		})
	}, unsupported); err != nil {
		return err
	}
	if err := store.NewInboundStore(db).RangeForRecovery(ctx, func(inbound inboundcontract.Inbound) error { return document(inbound) }, unsupported); err != nil {
		return err
	}
	gateway, err := store.NewGatewayStore(db).Load(ctx)
	if err != nil {
		return err
	}
	return document(gateway)
}
