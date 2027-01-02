package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"os"
	"path/filepath"

	recovery "github.com/Asutorufa/yuhaiin/pkg/backup/recovery"
	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	storagesqlite "github.com/Asutorufa/yuhaiin/pkg/db/sqlite"
	managementauth "github.com/Asutorufa/yuhaiin/pkg/management/auth"
	"github.com/Asutorufa/yuhaiin/pkg/management/identity"
	"github.com/Asutorufa/yuhaiin/pkg/utils/lockfile"
)

func initializationOptions(flags *flag.FlagSet) *managementauth.RuntimeOptions {
	options := &managementauth.RuntimeOptions{}
	if code, ok := os.LookupEnv("YUHAIIN_INITIALIZATION_CODE"); ok {
		options.InitializationCode = new(code)
	}
	// Func keeps the secret out of flag defaults and parse-error output.
	flags.Func("initialization-code", "first-time setup code (overrides YUHAIIN_INITIALIZATION_CODE; ys_ plus 32 bytes encoded as unpadded base64url)", func(code string) error {
		options.InitializationCode = new(code)
		return nil
	})
	return options
}

// Optional manual bootstrap/recovery requires local execution and access to the
// private identity database. Normal first-time setup uses the startup code.
// Passwords are supplied only to the password derivation client, never to this command.
func authCommand(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: yuhaiin auth bootstrap -login <name> [-path <data-directory>] | auth recover -id <user-id> [-path <data-directory>]")
	}
	action := args[0]
	flags := flag.NewFlagSet("auth", flag.ContinueOnError)
	dir := flags.String("path", configuration.DataDir.Load(), "data directory")
	login := flags.String("login", "", "initial administrator login")
	id := flags.String("id", "", "user ID for local credential recovery")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || action != "bootstrap" && action != "recover" {
		return errors.New("invalid auth command")
	}
	ctx := context.Background()
	lifecycle, err := lockfile.Acquire(filepath.Join(*dir, ".configuration.lock"))
	if err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	if lifecycle != nil {
		defer lifecycle.Close()
	}
	if err := recovery.GuardMaintenance(*dir); err != nil {
		return err
	}
	db, err := storagesqlite.OpenManagement(ctx, filepath.Join(*dir, "management.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	store := identity.NewStore(db.DB())
	if action == "bootstrap" {
		u, enrollment, err := store.CreateUser(ctx, "local", *login, identity.Admin, true)
		if err != nil {
			return err
		}
		return json.MarshalWrite(os.Stdout, struct {
			User       identity.User             `json:"user"`
			Enrollment identity.IssuedCredential `json:"enrollment"`
		}{u, enrollment})
	}
	if *id == "" {
		return errors.New("local recovery requires -id")
	}
	enrollment, err := store.ResetEnrollment(ctx, "local", *id)
	if err != nil {
		return err
	}
	return json.MarshalWrite(os.Stdout, enrollment)
}
