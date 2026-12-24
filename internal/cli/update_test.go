package cli

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestVerifyDownloadedBinary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "licscan-test")
	data := []byte("binary contents")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	sum := sha256.Sum256(data)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "%x  licscan-test\n", sum)
	}))
	defer server.Close()

	require.NoError(t, verifyDownloadedBinary(path, server.URL, "licscan-test"))
}

func TestVerifyDownloadedBinaryRejectsMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "licscan-test")
	require.NoError(t, os.WriteFile(path, []byte("tampered"), 0o600))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "0000000000000000000000000000000000000000000000000000000000000000  licscan-test\n")
	}))
	defer server.Close()

	require.ErrorContains(t, verifyDownloadedBinary(path, server.URL, "licscan-test"), "SHA-256 mismatch")
}
