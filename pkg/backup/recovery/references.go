package recovery

import (
	"context"
	"encoding/json/v2"
	"slices"

	nodecontract "github.com/Asutorufa/yuhaiin/pkg/contract/node"
)

// isRecoveryFileReference reports whether a stored member names a file. URLs,
// websocket paths and inline key bytes are not file dependencies.
func isRecoveryFileReference(key string) bool {
	return slices.Contains([]string{"cert_file_path", "key_file_path", "certFile", "keyFile", "certificateFile", "library_path"}, key)
}

// eachMember calls visit for every object member in document, outer members
// first. visit may replace the member.
func eachMember(ctx context.Context, document any, visit func(object map[string]any, key string, value any) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch document := document.(type) {
	case map[string]any:
		for key, value := range document {
			if err := visit(document, key, value); err != nil {
				return err
			}
			if err := eachMember(ctx, value, visit); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range document {
			if err := eachMember(ctx, item, visit); err != nil {
				return err
			}
		}
	}
	return nil
}

// eachFileReference calls visit for every file that a configuration document
// names. Protocol-owned identity files are inventoried by their protocols.
func eachFileReference(ctx context.Context, document any, visit func(key, path string) error) error {
	data, err := json.Marshal(document)
	if err != nil {
		return err
	}
	var tree any
	if err := json.Unmarshal(data, &tree); err != nil {
		return err
	}
	return eachMember(ctx, tree, func(_ map[string]any, key string, value any) error {
		if path, ok := value.(string); ok && path != "" && isRecoveryFileReference(key) {
			return visit(key, path)
		}
		return nil
	})
}

// eachProtocol calls visit for every protocol of a chain, including the two
// sides of a network split.
func eachProtocol(chain []nodecontract.Protocol, visit func(nodecontract.Protocol) error) error {
	for _, protocol := range chain {
		if err := visit(protocol); err != nil {
			return err
		}
		if split := protocol.NetworkSplit; split != nil {
			for _, side := range []*nodecontract.Protocol{split.TCP, split.UDP} {
				if side != nil {
					if err := eachProtocol([]nodecontract.Protocol{*side}, visit); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}
