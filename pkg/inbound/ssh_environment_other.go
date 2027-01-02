//go:build !linux || android

package inbound

import (
	"context"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
)

func detectSSHEnvironment(context.Context) contract.SSHEnvironment {
	return contract.SSHEnvironment{Error: "SSH sessions require Linux"}
}
