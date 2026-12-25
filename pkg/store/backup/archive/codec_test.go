package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"filippo.io/age"

	contractrecovery "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"
	"github.com/Asutorufa/yuhaiin/pkg/storage/sqlite"
)

func recoveryFixture(t *testing.T) (string, contractrecovery.Manifest, *age.HybridIdentity) {
	t.Helper()
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, "identity"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"identity/device.json": []byte("private-device-key")} {
		if err := os.WriteFile(filepath.Join(directory, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := sqlite.Open(t.Context(), filepath.Join(directory, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB().Write().ExecContext(t.Context(), "INSERT INTO metadata(key,value) VALUES('archive_fixture',?)", strings.Repeat("private configuration and key material", 7000)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	schema, err := sqlite.SupportedSchemaVersion("configuration")
	if err != nil {
		t.Fatal(err)
	}
	manifest := contractrecovery.Manifest{
		ID: uuid.New().String(), InstanceID: uuid.New().String(), CreatedAt: time.Now().UTC(), Consistency: "offline-maintenance",
		Build: contractrecovery.Build{Version: "fixture", Platform: runtime.GOOS, Architecture: runtime.GOARCH, GoVersion: runtime.Version()},
		Files: []contractrecovery.File{{Path: "state.db", Role: "configuration_database", SchemaVersion: schema}, {Path: "identity/device.json", Role: "protocol_identity"}},
	}
	return directory, manifest, identity
}

func encryptedRecoveryFixture(t *testing.T) ([]byte, contractrecovery.Manifest, *age.HybridIdentity) {
	t.Helper()
	directory, manifest, key := recoveryFixture(t)
	var encrypted bytes.Buffer
	written, err := Write(t.Context(), &encrypted, directory, manifest, Encryption{Recipient: key.Recipient().String()})
	if err != nil {
		t.Fatal(err)
	}
	return encrypted.Bytes(), written, key
}

func TestRecoveryArchiveStillVerifiesVersionOne(t *testing.T) {
	directory, manifest, key := recoveryFixture(t)
	var current bytes.Buffer
	manifest, err := Write(t.Context(), &current, directory, manifest, Encryption{Recipient: key.Recipient().String()})
	if err != nil {
		t.Fatal(err)
	}
	manifest.Version = 1
	var payload bytes.Buffer
	for _, file := range manifest.Files {
		data, err := os.ReadFile(filepath.Join(directory, file.Path))
		if err != nil {
			t.Fatal(err)
		}
		payload.Write(data)
	}
	archive := maliciousRecovery(t, manifest, payload.Bytes(), key)
	prepared, err := Prepare(t.Context(), bytes.NewReader(archive), t.TempDir(), Decryption{Identity: key.String()})
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if prepared.Manifest.Version != 1 || prepared.Manifest.CompleteInventory {
		t.Fatal("legacy component inventory was incorrectly promoted to a complete deployment")
	}
}

func TestRecoveryManifestStartupAndExternalDependencyBoundaries(t *testing.T) {
	_, valid, _ := encryptedRecoveryFixture(t)
	valid.CompleteInventory = true
	valid.SourceDirectory = "/original/deployment"
	valid.Runtime = &contractrecovery.Runtime{ManagementTLS: "disabled", WorkingDirectory: "/original/cwd"}
	valid.Files[1].Role = "dependency"
	valid.Files[1].SourcePath = "/external/key.pem"
	if err := ValidateManifest(valid); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*contractrecovery.Manifest){
		func(m *contractrecovery.Manifest) { m.Version = 1 },
		func(m *contractrecovery.Manifest) { m.SourceDirectory = "relative" },
		func(m *contractrecovery.Manifest) { m.Runtime = nil },
		func(m *contractrecovery.Manifest) { m.Runtime.WorkingDirectory = "relative" },
		func(m *contractrecovery.Manifest) { m.Runtime.ManagementAuth = true },
		func(m *contractrecovery.Manifest) { m.Runtime.ManagementTLS = "files" },
		func(m *contractrecovery.Manifest) { m.Runtime.CertificateFile = "/unexpected.pem" },
		func(m *contractrecovery.Manifest) { m.Files[1].SourcePath = "../external/key" },
		func(m *contractrecovery.Manifest) { m.Files[1].Role = "protocol_identity" },
	} {
		bad := valid
		bad.Runtime = new(*valid.Runtime)
		bad.Files = slices.Clone(valid.Files)
		mutate(&bad)
		if err := ValidateManifest(bad); err == nil {
			t.Fatal("incomplete or unsafe startup inventory accepted")
		}
	}
}

func TestRecoveryArchiveEncryptedRoundTripAndPrivateStaging(t *testing.T) {
	directory, manifest, key := recoveryFixture(t)
	var output bytes.Buffer
	written, err := Write(t.Context(), &output, directory, manifest, Encryption{Recipient: key.Recipient().String()})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(output.Bytes(), []byte("private-device-key")) || bytes.Contains(output.Bytes(), []byte(manifest.InstanceID)) {
		t.Fatal("plaintext escaped encrypted archive")
	}
	// The caller's inventory is not mutated when digests are populated.
	if manifest.Files[0].SHA256 != "" {
		t.Fatal("caller manifest mutated")
	}
	parent := t.TempDir()
	prepared, err := Prepare(t.Context(), bytes.NewReader(output.Bytes()), parent, Decryption{Identity: key.String()})
	if err != nil {
		t.Fatal(err)
	}
	stage := prepared.Directory()
	for _, file := range written.Files {
		want, err := os.ReadFile(filepath.Join(directory, file.Path))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(stage, file.Path))
		if err != nil || !bytes.Equal(want, got) {
			t.Fatal("restored content mismatch")
		}
		info, err := os.Stat(filepath.Join(stage, file.Path))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatal("staged private file permissions")
		}
	}
	if prepared.Manifest.InstanceID != manifest.InstanceID || prepared.Manifest.Files[0].SHA256 != written.Files[0].SHA256 {
		t.Fatal("authenticated manifest changed")
	}
	if err := prepared.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("staging directory leaked")
	}
}

func TestRecoveryArchiveRejectsCorruptionWrongIdentityAndTruncation(t *testing.T) {
	original, _, key := encryptedRecoveryFixture(t)
	wrong, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string][]byte{"wrong-identity": bytes.Clone(original), "header": bytes.Clone(original), "middle": bytes.Clone(original), "last-tag": bytes.Clone(original), "truncated-final-byte": original[:len(original)-1], "truncated-chunk": original[:len(original)-65536], "trailing-ciphertext": append(bytes.Clone(original), 1)}
	mutations["header"][5] ^= 1
	mutations["middle"][len(original)/2] ^= 1
	mutations["last-tag"][len(original)-1] ^= 1
	for name, data := range mutations {
		t.Run(name, func(t *testing.T) {
			identity := key
			if name == "wrong-identity" {
				identity = wrong
			}
			parent := t.TempDir()
			prepared, err := Prepare(t.Context(), bytes.NewReader(data), parent, Decryption{Identity: identity.String()})
			if prepared != nil || !errors.Is(err, ErrInvalid) {
				t.Fatalf("bad archive accepted: %v", err)
			}
			entries, err := os.ReadDir(parent)
			if err != nil || len(entries) != 0 {
				t.Fatal("failed verification left private staging behind")
			}
		})
	}
}

func maliciousRecovery(t *testing.T, manifest contractrecovery.Manifest, payload []byte, key *age.HybridIdentity) []byte {
	t.Helper()
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	encrypted, err := age.Encrypt(&output, key.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(encrypted, recoveryMagic); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(encrypted, binary.BigEndian, uint32(len(data))); err != nil {
		t.Fatal(err)
	}
	if _, err := encrypted.Write(data); err != nil {
		t.Fatal(err)
	}
	if _, err := encrypted.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := encrypted.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func TestRecoveryManifestAndUntrustedInventory(t *testing.T) {
	_, valid, key := encryptedRecoveryFixture(t)
	for _, name := range []string{"../outside", "/absolute", "C:/private", "nested/../../outside", "nested\\outside", "nested//name", ".", "a/./b", ".configuration.lock", ".recovery-stage-evil/key", "COM1.key", "name:stream", "name.", "name\nkey"} {
		t.Run(name, func(t *testing.T) {
			bad := valid
			bad.Files = append([]contractrecovery.File(nil), valid.Files...)
			bad.Files[0].Path = name
			data := maliciousRecovery(t, bad, nil, key)
			parent := t.TempDir()
			if prepared, err := Prepare(t.Context(), bytes.NewReader(data), parent, Decryption{Identity: key.String()}); err == nil {
				_ = prepared.Close()
				t.Fatal("unsafe archive path accepted")
			}
			entries, _ := os.ReadDir(parent)
			if len(entries) != 0 {
				t.Fatal("unsafe inventory created staging files")
			}
		})
	}
	for _, mutate := range []func(*contractrecovery.Manifest){
		func(m *contractrecovery.Manifest) { m.Version = RecoveryVersion + 1 },
		func(m *contractrecovery.Manifest) { m.Files = nil },
		func(m *contractrecovery.Manifest) { m.Files[0].Size = math.MaxInt64 },
		func(m *contractrecovery.Manifest) { m.Files[0].Size = -1 },
		func(m *contractrecovery.Manifest) { m.Files[0].SHA256 = "bad" },
		func(m *contractrecovery.Manifest) { m.Files[0].Role = "symlink" },
		func(m *contractrecovery.Manifest) { m.Consistency = "independent-live-snapshots" },
		func(m *contractrecovery.Manifest) { m.Files[1].Path = strings.ToUpper(m.Files[0].Path) },
		func(m *contractrecovery.Manifest) {
			m.Files = append(m.Files, contractrecovery.File{Path: "state.db/a", Role: "dependency", SHA256: m.Files[0].SHA256}, contractrecovery.File{Path: "state.db.b", Role: "dependency", SHA256: m.Files[0].SHA256})
		},
	} {
		bad := valid
		bad.Files = append([]contractrecovery.File(nil), valid.Files...)
		mutate(&bad)
		if err := ValidateManifest(bad); err == nil {
			t.Fatal("malicious manifest accepted")
		}
	}
}

func TestRecoveryArchiveRejectsAuthenticatedMissingExtraAndWrongContent(t *testing.T) {
	_, manifest, key := encryptedRecoveryFixture(t)
	manifest.Files = manifest.Files[:1]
	manifest.Files[0].Size = 4
	hash := sha256.Sum256([]byte("data"))
	manifest.Files[0].SHA256 = hex.EncodeToString(hash[:])
	for name, payload := range map[string][]byte{"missing": []byte("dat"), "extra": []byte("dataX"), "hash": []byte("evil")} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			data := maliciousRecovery(t, manifest, payload, key)
			if prepared, err := Prepare(t.Context(), bytes.NewReader(data), parent, Decryption{Identity: key.String()}); err == nil {
				_ = prepared.Close()
				t.Fatal("invalid authenticated content accepted")
			}
			entries, _ := os.ReadDir(parent)
			if len(entries) != 0 {
				t.Fatal("failed content verification leaked staging")
			}
		})
	}
}

func TestRecoveryArchivePassphraseAndKDFBounds(t *testing.T) {
	directory, manifest, _ := recoveryFixture(t)
	var output bytes.Buffer
	secret := "correct horse recovery fixture"
	if _, err := Write(t.Context(), &output, directory, manifest, Encryption{Passphrase: secret}); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(t.Context(), bytes.NewReader(output.Bytes()), t.TempDir(), Decryption{Passphrase: "incorrect passphrase"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("incorrect passphrase accepted")
	}
	prepared, err := Prepare(t.Context(), bytes.NewReader(output.Bytes()), t.TempDir(), Decryption{Passphrase: secret})
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	// Reject malicious scrypt work factors before running an expensive KDF.
	hostile := bytes.Replace(output.Bytes(), []byte(" 18\n"), []byte(" 30\n"), 1)
	if bytes.Equal(hostile, output.Bytes()) {
		t.Fatal("scrypt fixture did not contain default work factor")
	}
	if _, err := Prepare(t.Context(), bytes.NewReader(hostile), t.TempDir(), Decryption{Passphrase: secret}); !errors.Is(err, ErrInvalid) {
		t.Fatal("hostile KDF cost accepted")
	}
}

type recoveryWriteHook struct {
	writer io.Writer
	hook   func()
}

func (w *recoveryWriteHook) Write(p []byte) (int, error) {
	if w.hook != nil {
		hook := w.hook
		w.hook = nil
		hook()
	}
	return w.writer.Write(p)
}

func TestRecoveryCreationRejectsSourceChangesAndCancellation(t *testing.T) {
	directory, manifest, key := recoveryFixture(t)
	var output bytes.Buffer
	writer := &recoveryWriteHook{writer: &output, hook: func() {
		if err := os.WriteFile(filepath.Join(directory, "identity/device.json"), []byte("changed-device-key"), 0o600); err != nil {
			t.Fatal(err)
		}
	}}
	if _, err := Write(t.Context(), writer, directory, manifest, Encryption{Recipient: key.Recipient().String()}); err == nil {
		t.Fatal("source changed after digest but creation succeeded")
	}
	ctx, cancel := context.WithCancel(t.Context())
	writer = &recoveryWriteHook{writer: io.Discard, hook: cancel}
	if _, err := Write(ctx, writer, directory, manifest, Encryption{Recipient: key.Recipient().String()}); !errors.Is(err, context.Canceled) {
		t.Fatalf("creation cancellation lost: %v", err)
	}
	if _, err := Prepare(ctx, bytes.NewReader(output.Bytes()), t.TempDir(), Decryption{Identity: key.String()}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled restore accepted")
	}
}

func TestRecoveryArchiveFilePublicationAndSymlinkProtection(t *testing.T) {
	directory, manifest, key := recoveryFixture(t)
	output := filepath.Join(t.TempDir(), "backup.yhb")
	if _, err := WriteFile(t.Context(), output, directory, manifest, Encryption{Recipient: key.Recipient().String()}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFile(t.Context(), output, directory, manifest, Encryption{Recipient: key.Recipient().String()}); err == nil {
		t.Fatal("existing archive overwritten")
	}
	after, _ := os.ReadFile(output)
	if !bytes.Equal(before, after) {
		t.Fatal("existing archive changed")
	}
	entries, _ := os.ReadDir(filepath.Dir(output))
	if len(entries) != 1 {
		t.Fatal("temporary archive leaked")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Remove(filepath.Join(directory, "identity/device.json")); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("outside secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(directory, "identity/device.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(t.Context(), io.Discard, directory, manifest, Encryption{Recipient: key.Recipient().String()}); err == nil {
		t.Fatal("symlink included in archive")
	}
}

type appendDuringRecovery struct {
	io.Writer
	append func()
}

func (w *appendDuringRecovery) Write(p []byte) (int, error) {
	if len(p) > 4096 && w.append != nil {
		appendSource := w.append
		w.append = nil
		appendSource()
	}
	return w.Writer.Write(p)
}
func TestRecoveryCreationRejectsSourceGrowthWhileStreaming(t *testing.T) {
	directory, manifest, key := recoveryFixture(t)
	writer := &appendDuringRecovery{Writer: io.Discard, append: func() {
		file, err := os.OpenFile(filepath.Join(directory, "state.db"), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte("changed while streaming")); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}}
	if _, err := Write(t.Context(), writer, directory, manifest, Encryption{Recipient: key.Recipient().String()}); err == nil {
		t.Fatal("source growth during bounded copy was ignored")
	}
	if writer.append != nil {
		t.Fatal("fixture did not grow the active source")
	}
}

func TestRecoveryRequirementVersionBoundary(t *testing.T) {
	_, valid, _ := encryptedRecoveryFixture(t)
	if valid.Version != 2 {
		t.Fatal("ordinary archives must remain readable by v2 readers")
	}
	for _, kind := range []string{"missing_dependency", "external_runtime", "missing_web_assets", "protocol_reconfiguration", "inactive_node_configuration", "inactive_inbound_configuration"} {
		item := contractrecovery.Requirement{Kind: kind, Path: "/source/not-captured.pem"}
		if kind == "protocol_reconfiguration" || strings.HasPrefix(kind, "inactive_") {
			item.Path = ""
			item.NodeID = "node"
		}
		manifest := valid
		manifest.Requirements = []contractrecovery.Requirement{item}
		if err := ValidateManifest(manifest); err == nil {
			t.Fatal("new semantics accepted under old version", kind)
		}
		manifest.Version = 3
		if err := ValidateManifest(manifest); err != nil {
			t.Fatal(kind, err)
		}
		manifest.Version = 1
		if err := ValidateManifest(manifest); err == nil {
			t.Fatal("legacy manifest admitted new semantics")
		}
	}
	for _, source := range []string{"relative/key", "/path/\x00key", "/path/\nkey"} {
		manifest := valid
		manifest.Version = 3
		manifest.Requirements = []contractrecovery.Requirement{{Kind: "missing_dependency", Path: source}}
		if err := ValidateManifest(manifest); err == nil {
			t.Fatal("unsafe requirement admitted")
		}
	}
}

func TestLegacyX25519RecipientAndIdentityCompatibility(t *testing.T) {
	const (
		legacyIdentity  = "AGE-SECRET-KEY-10HKEGRQJYPMEPYAYV6WVTES6XCHCNUKCCR634N08Y6VPDWNNKC0S78NLAZ"
		legacyRecipient = "age1nahxrjjry7zg4dw6ek3llfxvce25tvyshay306q56zskc42jygeshspnp8"
	)
	if err := (Encryption{Recipient: legacyRecipient}).Validate(); err != nil {
		t.Fatalf("legacy X25519 recipient should remain valid: %v", err)
	}
	if _, err := ParseIdentity(legacyIdentity); err != nil {
		t.Fatalf("legacy X25519 identity should remain parseable: %v", err)
	}
	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := (Encryption{Recipient: hybrid.Recipient().String()}).Validate(); err != nil {
		t.Fatalf("post-quantum hybrid recipient should be valid: %v", err)
	}
	if _, err := ParseIdentity(hybrid.String()); err != nil {
		t.Fatalf("post-quantum hybrid identity should be parseable: %v", err)
	}
}

func TestLegacyX25519ArchiveRoundTrip(t *testing.T) {
	stage, manifest, _ := recoveryFixture(t)
	identity, err := age.GenerateX25519Identity() //nolint:staticcheck // existing archives use X25519
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if _, err := Write(t.Context(), &archive, stage, manifest, Encryption{Recipient: identity.Recipient().String()}); err != nil {
		t.Fatal(err)
	}
	if IsPostQuantumRecipient(identity.Recipient().String()) {
		t.Fatal("X25519 recipient reported as post-quantum")
	}
	prepared, err := Prepare(t.Context(), bytes.NewReader(archive.Bytes()), t.TempDir(), Decryption{Identity: identity.String()})
	if err != nil {
		t.Fatal(err)
	}
	if err := prepared.Close(); err != nil {
		t.Fatal(err)
	}
}
