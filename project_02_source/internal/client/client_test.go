package client

import "testing"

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
	}

	for _, tc := range cases {
		got := sanitizeOutputFilename(tc.in, tc.fallback)
		if got != tc.want {
			t.Errorf("%s: sanitizeOutputFilename(%q, %q) = %q, want %q", tc.name, tc.in, tc.fallback, got, tc.want)
		}
	}
}
