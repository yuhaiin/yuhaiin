//go:build !unix

package protection

// syncDir: Windows cannot sync a directory handle; NTFS journals the
// rename itself.
func syncDir(string) error { return nil }
