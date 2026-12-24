package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestEnsureWebWasmSkipsAndAutoBuildsFromCleanSource(t *testing.T) {
	// 1. Standalone static directory without parent go.mod -> no-op, no error.
	standalone := filepath.Join(t.TempDir(), "web")
	if err := os.MkdirAll(standalone, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := ensureWebWasm(standalone); err != nil {
		t.Fatalf("expected nil for standalone web dir without go.mod, got: %v", err)
	}

	// 2. Assets already present -> fast-path no-op without invoking go build.
	root := t.TempDir()
	webDir := filepath.Join(root, "web")
	wasmDir := filepath.Join(webDir, "wasm")
	if err := os.MkdirAll(wasmDir, 0o700); err != nil {
		t.Fatalf("mkdir wasm: %v", err)
	}
	_ = os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example\n\ngo 1.26.0\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(root, "cmd", "wasm"), 0o700)
	_ = os.WriteFile(filepath.Join(wasmDir, "noteshare_crypto.wasm"), []byte{0x00, 0x61, 0x73, 0x6d}, 0o600)
	_ = os.WriteFile(filepath.Join(wasmDir, "wasm_exec.js"), []byte("// ok"), 0o600)

	if err := ensureWebWasm(webDir); err != nil {
		t.Fatalf("expected fast-path nil when WASM assets already exist, got: %v", err)
	}

	// 3. Clean source layout (no prebuilt .wasm or wasm_exec.js) -> auto-builds WASM & copies wasm_exec.js.
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not on PATH")
	}
	cleanRoot := t.TempDir()
	cleanWeb := filepath.Join(cleanRoot, "web")
	cleanCmd := filepath.Join(cleanRoot, "cmd", "wasm")
	if err := os.MkdirAll(cleanWeb, 0o700); err != nil {
		t.Fatalf("mkdir clean web: %v", err)
	}
	if err := os.MkdirAll(cleanCmd, 0o700); err != nil {
		t.Fatalf("mkdir clean cmd/wasm: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cleanRoot, "go.mod"), []byte("module cleanbootstrap\n\ngo 1.26.0\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cleanCmd, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	if err := ensureWebWasm(cleanWeb); err != nil {
		t.Fatalf("ensureWebWasm failed to auto-bootstrap clean source: %v", err)
	}

	wasmBytes, err := os.ReadFile(filepath.Join(cleanWeb, "wasm", "noteshare_crypto.wasm"))
	if err != nil {
		t.Fatalf("read generated noteshare_crypto.wasm: %v", err)
	}
	if len(wasmBytes) < 8 || !bytes.Equal(wasmBytes[:4], []byte{0x00, 0x61, 0x73, 0x6d}) {
		t.Fatalf("generated noteshare_crypto.wasm missing WebAssembly magic header")
	}
	execBytes, err := os.ReadFile(filepath.Join(cleanWeb, "wasm", "wasm_exec.js"))
	if err != nil || len(execBytes) < 100 {
		t.Fatalf("generated wasm_exec.js missing or unexpectedly small (len=%d, err=%v)", len(execBytes), err)
	}
}
