//go:build !linux && !darwin

package servicehost

import backupapp "github.com/Asutorufa/yuhaiin/pkg/backup"

func NewRecoveryMaintainer(string) backupapp.RecoveryMaintainer { return nil }
