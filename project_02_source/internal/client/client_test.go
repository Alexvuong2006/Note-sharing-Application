package client

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	appcrypto "noteshare/internal/crypto"
	"noteshare/internal/e2ee"
)

func TestSanitizeOutputFilename(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		fallback string
		want     string
	}{
		{"normal", "report.pdf", "note_1", "report.pdf"},
		{"unix traversal", "../../etc/passwd", "note_1", "passwd"},
		{"windows traversal", `C:\Users\victim\..\..\secret.txt`, "note_1", "secret.txt"},
		{"mixed separators", `dir\sub/final.docx`, "note_1", "final.docx"},
		{"dot", ".", "note_fallback", "note_fallback"},
		{"dotdot", "..", "note_fallback", "note_fallback"},
		{"empty", "   ", "msg_fallback", "msg_fallback"},
		{"slash only", "/", "msg_fallback", "msg_fallback"},
		{"ntfs stream", "report.txt:hidden.exe", "note_1", "report.txt_hidden.exe"},
		{"drive relative", "C:evil.txt", "note_1", "C_evil.txt"},
		{"forbidden characters", `a<b>c"d|e?f*.txt`, "note_1", "a_b_c_d_e_f_.txt"},
		{"reserved device", "CON", "note_1", "_CON"},
		{"reserved device with extension", "nul.txt", "note_1", "_nul.txt"},
		{"control and escape characters", "a\x00b\x1b[31m\n.txt", "note_1", "ab[31m.txt"},
		{"right-to-left override", "invoice\u202Efdp.exe", "note_1", "invoicefdp.exe"},
		{"trailing dots and spaces", "run.exe. . ", "note_1", "run.exe"},
		{"trailing unicode space", "run.exe.\u00a0", "note_1", "run.exe"},
		{"hidden file", ".env", "note_1", "_.env"},
		{"unsafe fallback", "", "../../x:y", "x_y"},
		{"nothing usable", "..", "..", "note.bin"},
		{"unicode kept", "Báo cáo đồ án.pdf", "note_1", "Báo cáo đồ án.pdf"},
	}

	for _, tc := range cases {
		got := sanitizeOutputFilename(tc.in, tc.fallback)
		if got != tc.want {
			t.Errorf("%s: sanitizeOutputFilename(%q, %q) = %q, want %q", tc.name, tc.in, tc.fallback, got, tc.want)
		}
	}
}

func TestSanitizeOutputFilenameLimitsLength(t *testing.T) {
	got := sanitizeOutputFilename(strings.Repeat("ă", 300)+".pdf", "note_1")
	if len(got) > maxOutputNameBytes || !strings.HasSuffix(got, ".pdf") {
		t.Fatalf("unexpected long name result (%d bytes): %q", len(got), got)
	}
	// The cut lands right after ". ", and the text after the last dot is too long for an extension.
	stem := strings.Repeat("a", maxOutputNameBytes-2)
	if got := sanitizeOutputFilename(stem+". "+strings.Repeat("b", 50), "note_1"); got != stem {
		t.Fatalf("name still ends with a dot or space after the cut: %q", got)
	}
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	return string(data)
}

func TestWriteOutputNeverReplacesFilesByDefault(t *testing.T) {
	t.Chdir(t.TempDir())
	c := New("", t.TempDir())
	if err := os.WriteFile("report.txt", []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A name chosen by the sender gets a suffix instead.
	for _, want := range []string{"report (1).txt", "report (2).txt"} {
		got, err := c.writeOutput("", "report.txt", "id", []byte("theirs"))
		if err != nil || got != want {
			t.Fatalf("writeOutput = %q, %v; want %q", got, err, want)
		}
	}
	// An explicit path is refused.
	if _, err := c.writeOutput("report.txt", "x", "id", []byte("theirs")); !errors.Is(err, ErrOutputExists) {
		t.Fatalf("expected ErrOutputExists, got %v", err)
	}
	if got := readFile(t, "report.txt"); got != "mine" {
		t.Fatalf("existing file was changed to %q", got)
	}

	// A dangling symlink is refused before anything is fetched. Creating one may need extra rights
	// on Windows, so the check is skipped there if it fails.
	if err := os.Symlink("missing-target", "dangling"); err == nil {
		if err := c.prepareOutputPath("dangling"); !errors.Is(err, ErrOutputExists) {
			t.Fatalf("dangling symlink: expected ErrOutputExists, got %v", err)
		}
	} else if runtime.GOOS != "windows" {
		t.Fatalf("Symlink: %v", err)
	}

	c.Overwrite = true
	if _, err := c.writeOutput("report.txt", "x", "id", []byte("theirs")); err != nil {
		t.Fatalf("writeOutput with Overwrite: %v", err)
	}
	if got := readFile(t, "report.txt"); got != "theirs" {
		t.Fatalf("expected --force to replace the file, got %q", got)
	}
	if left, _ := filepath.Glob(".noteshare-*"); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

// inboxServer serves one E2EE message to a logged-in client and counts delete requests.
type inboxServer struct {
	client       *Client
	returnedID   string // message_id in the response; defaults to the requested one
	deleteStatus int
	deletes      int
}

const (
	inboxPassword = "BobPass2026!"
	inboxMsgID    = "msg_0001"
)

func newInboxServer(t *testing.T) *inboxServer {
	t.Helper()
	salt, _ := appcrypto.GenerateKDFSalt()
	mk, err := appcrypto.DeriveMasterKey(inboxPassword, salt, fastClientKDF())
	if err != nil {
		t.Fatal(err)
	}
	priv, err := e2ee.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := e2ee.SealPrivateKey(mk, priv, "bob")
	if err != nil {
		t.Fatal(err)
	}

	s := &inboxServer{returnedID: inboxMsgID, deleteStatus: http.StatusOK}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			s.deletes++
			w.WriteHeader(s.deleteStatus)
			return
		}
		// Encrypted for whatever ID is returned, so decryption alone cannot reveal a swap.
		env, err := e2ee.EncryptForRecipient(priv.PublicKey().Bytes(), s.returnedID, []byte("secret"))
		if err != nil {
			t.Errorf("EncryptForRecipient: %v", err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message_id":           env.MessageID,
			"filename":             "from_alice.txt",
			"ephemeral_public_key": base64.RawURLEncoding.EncodeToString(env.EphemeralPublicKey),
			"encrypted_note_key":   base64.StdEncoding.EncodeToString(env.EncryptedNoteKey),
			"key_nonce":            base64.StdEncoding.EncodeToString(env.KeyNonce),
			"ciphertext":           base64.StdEncoding.EncodeToString(env.Ciphertext),
			"nonce":                base64.StdEncoding.EncodeToString(env.Nonce),
		})
	}))
	t.Cleanup(ts.Close)

	s.client = New(ts.URL, t.TempDir())
	s.client.KDFParams = fastClientKDF()
	if err := SaveSession(s.client.ConfigDir, Session{
		ServerURL: ts.URL, Username: "bob", Token: "tok", ExpiresAt: time.Now().Add(time.Hour),
		KDFSalt:             base64.RawURLEncoding.EncodeToString(salt),
		EncryptedPrivateKey: base64.StdEncoding.EncodeToString(sealed),
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestReceiveInboxKeepsServerCopyWhenFileCannotBeSaved(t *testing.T) {
	s := newInboxServer(t)
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(existing, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"file exists":            existing,
		"path is a directory":    dir,
		"parent is not a folder": filepath.Join(existing, "out.txt"),
	} {
		if _, err := s.client.ReceiveInbox(inboxMsgID, inboxPassword, out, true); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if s.deletes != 0 {
		t.Fatalf("message was deleted %d times although nothing was saved", s.deletes)
	}
	if got := readFile(t, existing); got != "mine" {
		t.Fatalf("existing file was changed to %q", got)
	}

	saved, err := s.client.ReceiveInbox(inboxMsgID, inboxPassword, filepath.Join(dir, "ok.txt"), true)
	if err != nil || readFile(t, saved) != "secret" || s.deletes != 1 {
		t.Fatalf("expected save then delete, got path=%q deletes=%d err=%v", saved, s.deletes, err)
	}
}

func TestReceiveInboxReportsFailedDelete(t *testing.T) {
	s := newInboxServer(t)
	s.deleteStatus = http.StatusInternalServerError
	saved, err := s.client.ReceiveInbox(inboxMsgID, inboxPassword, filepath.Join(t.TempDir(), "out.txt"), true)
	if !errors.Is(err, ErrServerCopyNotDeleted) {
		t.Fatalf("expected ErrServerCopyNotDeleted, got %v", err)
	}
	if readFile(t, saved) != "secret" {
		t.Fatal("the received file must still be saved")
	}
}

func TestReceiveInboxRejectsSwappedMessage(t *testing.T) {
	s := newInboxServer(t)
	s.returnedID = "msg_other"
	out := filepath.Join(t.TempDir(), "out.txt")
	if _, err := s.client.ReceiveInbox(inboxMsgID, inboxPassword, out, true); err == nil || !strings.Contains(err.Error(), "instead of the requested") {
		t.Fatalf("expected a swapped message to be rejected, got %v", err)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) || s.deletes != 0 {
		t.Fatalf("swapped message must not be saved or deleted (deletes=%d, stat=%v)", s.deletes, err)
	}
}
