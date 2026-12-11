package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kforbus3/provenance/backend/internal/config"
)

const sampleDump = "--\n-- PostgreSQL database dump\n--\nCREATE TABLE public.hosts (id uuid);\n" +
	"CREATE TABLE public.users (id uuid);\nCOPY public.hosts (id) FROM stdin;\n\\.\n" +
	"--\n-- PostgreSQL database dump complete\n--\n"

func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Backups written before compression are plain SQL, and they must keep restoring:
// the seven on disk when this ships are all of that kind.
func TestSQLReaderReadsCompressedAndPlainBackups(t *testing.T) {
	for name, in := range map[string][]byte{
		"compressed": gzipped(t, sampleDump),
		"plain":      []byte(sampleDump),
	} {
		r := newSQLReader(bytes.NewReader(in))
		got, err := io.ReadAll(r)
		if err != nil || string(got) != sampleDump || r.Failed() != nil {
			t.Errorf("%s: read %q, err=%v failed=%v; want the SQL back", name, got, err, r.Failed())
		}
	}
}

// A restore gives this to psql before the decryptor is running. Deciding the kind
// when the reader is made would block on a stream with nothing in it yet.
func TestSQLReaderWaitsForTheFirstRead(t *testing.T) {
	pr, pw := io.Pipe()
	r := newSQLReader(pr) // must not block: nothing has been written
	go func() {
		_, _ = pw.Write(gzipped(t, sampleDump))
		_ = pw.Close()
	}()
	if got, _ := io.ReadAll(r); string(got) != sampleDump {
		t.Fatalf("read %q", got)
	}
}

// gzip carries its own length and CRC, so a damaged backup is caught at the end of
// the stream instead of being applied as a shorter script.
func TestSQLReaderReportsADamagedStream(t *testing.T) {
	z := gzipped(t, strings.Repeat(sampleDump, 50))
	truncated := z[:len(z)/2]
	flipped := append([]byte(nil), z...)
	flipped[len(flipped)-5] ^= 0xff // inside the CRC/length trailer

	for name, in := range map[string][]byte{"truncated": truncated, "trailer": flipped} {
		r := newSQLReader(bytes.NewReader(in))
		_, _ = io.Copy(io.Discard, r)
		if r.Failed() == nil {
			t.Errorf("%s: a damaged backup read without complaint", name)
		}
	}
}

// encryptLikeCreate writes a backup file exactly as Create does (openssl, then the
// HMAC sidecar over the ciphertext), from plaintext the test chooses.
func encryptLikeCreate(t *testing.T, dir, name, pass string, plain []byte) {
	t.Helper()
	cmd := exec.Command("openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-salt", "-pass", "env:PROV_BK_PASS")
	cmd.Env = append(os.Environ(), "PROV_BK_PASS="+pass)
	cmd.Stdin = bytes.NewReader(plain)
	ct, err := cmd.Output()
	if err != nil {
		t.Fatalf("openssl: %v", err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, ct, 0o600); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, backupHMACKey(pass))
	mac.Write(ct)
	if err := os.WriteFile(path+hmacSuffix, []byte(hex.EncodeToString(mac.Sum(nil))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyReadsCompressedAndOlderPlainBackups(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available")
	}
	dir := t.TempDir()
	const pass = "verify-test-passphrase"
	svc := New(nil, &config.Config{BackupDir: dir, BackupPassphrase: pass}, discardLogger())

	newer := filePrefix + "20261211-030000" + fileSuffix
	older := filePrefix + "20261204-030000" + fileSuffix
	encryptLikeCreate(t, dir, newer, pass, gzipped(t, sampleDump))
	encryptLikeCreate(t, dir, older, pass, []byte(sampleDump))

	for _, name := range []string{newer, older} {
		v, err := svc.Verify(context.Background(), name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !v.OK() || v.Tables != 2 || v.Decrypted != int64(len(sampleDump)) {
			t.Errorf("%s: ok=%v tables=%d sql=%d problem=%q; want a sound 2-table dump of %d bytes",
				name, v.OK(), v.Tables, v.Decrypted, v.Problem(), len(sampleDump))
		}
	}

	// Encrypted intact (the tag matches) around a gzip stream cut short: refused by
	// name, not reported as an ordinary truncated dump.
	z := gzipped(t, strings.Repeat(sampleDump, 50))
	cut := filePrefix + "20261210-030000" + fileSuffix
	encryptLikeCreate(t, dir, cut, pass, z[:len(z)/2])
	if _, err := svc.Verify(context.Background(), cut); err == nil || !strings.Contains(err.Error(), "decompress") {
		t.Errorf("a damaged compressed backup verified: err=%v", err)
	}
}
