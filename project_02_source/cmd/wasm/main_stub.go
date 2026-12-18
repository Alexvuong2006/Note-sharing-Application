//go:build !(js && wasm)

package main

// Stub entrypoint so native `go vet ./...` and `go test ./...` succeed on cmd/wasm
// without requiring GOOS=js GOARCH=wasm.
func main() {}
