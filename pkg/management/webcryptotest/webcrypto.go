// Package webcryptotest derives management credentials the way clients do.
package webcryptotest

import (
	"bufio"
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/text/unicode/norm"
)

// Client runs the browser reference implementation in Node.js.
type Client struct {
	input  io.WriteCloser
	output *bufio.Scanner
}

func NewClient(t *testing.T) *Client {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js required for Web Crypto interoperability tests")
	}
	cmd := exec.CommandContext(t.Context(), "node", filepath.Join("..", "..", "..", "example", "management-auth", "bridge.mjs"))
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		if err := cmd.Wait(); err != nil && !errors.Is(err, io.EOF) {
			t.Logf("client exit: %v %s", err, stderr.String())
		}
	})
	return &Client{in, bufio.NewScanner(out)}
}

func (c *Client) Call(t *testing.T, request any, out any) {
	t.Helper()
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.input.Write(append(data, '\n')); err != nil {
		t.Fatal(err)
	}
	if !c.output.Scan() {
		t.Fatalf("client response missing: %v", c.output.Err())
	}
	if err := json.Unmarshal(c.output.Bytes(), out); err != nil {
		t.Fatalf("client response error: %v", err)
	}
}

// Derive derives the credential a client sends for password.
func Derive(t testing.TB, password, encodedSalt string, iterations, size int) string {
	t.Helper()
	salt, err := base64.RawURLEncoding.DecodeString(encodedSalt)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := pbkdf2.Key(sha256.New, norm.NFC.String(password), salt, iterations, size)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(derived)
}
