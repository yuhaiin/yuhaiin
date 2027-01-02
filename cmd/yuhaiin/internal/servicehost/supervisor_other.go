//go:build !darwin

package servicehost

import "errors"

func SuperviseLaunchd([]string) error {
	return errors.New("launchd maintenance is unavailable on this platform")
}
