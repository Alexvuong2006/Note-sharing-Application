package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func fileNonEmpty(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() > 0
}

// ensureWebWasm checks whether webDir/wasm/{noteshare_crypto.wasm,wasm_exec.js} exist.
// When running directly from a clean source archive (where prebuilt binaries were stripped),
// it automatically compiles ./cmd/wasm (GOOS=js GOARCH=wasm) and copies wasm_exec.js from GOROOT
// if the Go toolchain and cmd/wasm sources are present. Errors are logged as non-fatal warnings
// so the HTTP API server can still start in minimal runtime environments without a Go SDK.
func ensureWebWasm(webDir string) error {
	if strings.TrimSpace(webDir) == "" {
		return nil
	}
	absWebDir, err := filepath.Abs(webDir)
	if err != nil {
		return err
	}
	wasmOutDir := filepath.Join(absWebDir, "wasm")
	wasmBinPath := filepath.Join(wasmOutDir, "noteshare_crypto.wasm")
	wasmExecPath := filepath.Join(wasmOutDir, "wasm_exec.js")

	needBin := !fileNonEmpty(wasmBinPath)
	needExec := !fileNonEmpty(wasmExecPath)
	if !needBin && !needExec {
		return nil
	}

	sourceDir := filepath.Dir(absWebDir)
	if !fileNonEmpty(filepath.Join(sourceDir, "go.mod")) {
		return nil
	}
	wasmCmdDir := filepath.Join(sourceDir, "cmd", "wasm")
	if info, statErr := os.Stat(wasmCmdDir); statErr != nil || !info.IsDir() {
		return nil
	}

	goBin, err := exec.LookPath("go")
	if err != nil {
		return fmt.Errorf("go toolchain not found on PATH to auto-build WebAssembly assets: %w", err)
	}

	if err := os.MkdirAll(wasmOutDir, 0o755); err != nil {
		return fmt.Errorf("create wasm output dir: %w", err)
	}

	if needExec {
		gorootCmd := exec.Command(goBin, "env", "GOROOT")
		gorootCmd.Dir = sourceDir
		gorootOut, err := gorootCmd.Output()
		if err != nil {
			return fmt.Errorf("query go env GOROOT: %w", err)
		}
		goroot := strings.TrimSpace(string(gorootOut))
		var srcExec string
		for _, candidate := range []string{
			filepath.Join(goroot, "lib", "wasm", "wasm_exec.js"),
			filepath.Join(goroot, "misc", "wasm", "wasm_exec.js"),
		} {
			if fileNonEmpty(candidate) {
				srcExec = candidate
				break
			}
		}
		if srcExec == "" {
			return fmt.Errorf("wasm_exec.js not found under GOROOT=%s", goroot)
		}
		data, err := os.ReadFile(srcExec)
		if err != nil {
			return fmt.Errorf("read %s: %w", srcExec, err)
		}
		tmpExec := wasmExecPath + ".tmp"
		if err := os.WriteFile(tmpExec, data, 0o644); err != nil {
			return fmt.Errorf("write wasm_exec.js: %w", err)
		}
		if err := os.Rename(tmpExec, wasmExecPath); err != nil {
			_ = os.Remove(tmpExec)
			return fmt.Errorf("rename wasm_exec.js: %w", err)
		}
	}

	if needBin {
		log.Printf("WebAssembly bundle missing in %s; auto-compiling ./cmd/wasm...", wasmOutDir)
		tmpBin := wasmBinPath + ".tmp"
		cmd := exec.Command(goBin, "build", "-ldflags=-s -w", "-o", tmpBin, "./cmd/wasm")
		cmd.Dir = sourceDir
		env := make([]string, 0, len(os.Environ())+2)
		for _, kv := range os.Environ() {
			upper := strings.ToUpper(kv)
			if strings.HasPrefix(upper, "GOOS=") || strings.HasPrefix(upper, "GOARCH=") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env, "GOOS=js", "GOARCH=wasm")
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.Remove(tmpBin)
			return fmt.Errorf("compile ./cmd/wasm: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		if err := os.Rename(tmpBin, wasmBinPath); err != nil {
			_ = os.Remove(tmpBin)
			return fmt.Errorf("rename noteshare_crypto.wasm: %w", err)
		}
		log.Printf("WebAssembly bundle ready: %s", wasmBinPath)
	}
	return nil
}
