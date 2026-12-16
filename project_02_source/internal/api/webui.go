package api

import (
	"bytes"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const webContentSecurityPolicy = "default-src 'self'; " +
	"script-src 'self' 'wasm-unsafe-eval'; " +
	"worker-src 'self' blob:; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: blob:; " +
	"connect-src 'self' http: https:; " +
	"frame-ancestors 'none'; " +
	"base-uri 'self'"

// WebUI serves static SPA assets from a directory on disk and rewrites <base href="./">
// when serving index.html from nested routes such as /s/{share_id}.
type WebUI struct {
	dir string
}

// NewWebUI validates dir (must contain index.html) and returns a WebUI handler helper.
func NewWebUI(dir string) (*WebUI, error) {
	cleaned := filepath.Clean(strings.TrimSpace(dir))
	indexPath := filepath.Join(cleaned, "index.html")
	info, err := os.Stat(indexPath)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, os.ErrNotExist
	}
	return &WebUI{dir: cleaned}, nil
}

// ServeIndex serves index.html, optionally rewriting <base href="./"> to baseHref
// (e.g., "/" for nested routes like /s/{share_id}) so relative assets resolve cleanly.
func (u *WebUI) ServeIndex(baseHref string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := os.ReadFile(filepath.Join(u.dir, "index.html"))
		if err != nil {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "web UI index.html not found")
			return
		}
		if baseHref != "" {
			replacement := []byte(`<base href="` + baseHref + `">`)
			raw = bytes.Replace(raw, []byte(`<base href="./">`), replacement, 1)
			raw = bytes.Replace(raw, []byte(`<base href='./'>`), replacement, 1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", webContentSecurityPolicy)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}
}

// RegisterRoutes mounts the SPA entry page and static asset directories (css, js, wasm).
func (u *WebUI) RegisterRoutes(mux *http.ServeMux) {
	fs := http.FileServer(http.Dir(u.dir))

	serveAsset := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanPath := path.Clean("/" + r.URL.Path)
		if strings.Contains(cleanPath, "..") {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid asset path")
			return
		}
		switch strings.ToLower(path.Ext(cleanPath)) {
		case ".wasm":
			w.Header().Set("Content-Type", "application/wasm")
		case ".js", ".mjs":
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		case ".css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		}
		fs.ServeHTTP(w, r)
	})

	mux.Handle("GET /{$}", u.ServeIndex(""))
	mux.Handle("GET /index.html", u.ServeIndex(""))
	mux.Handle("GET /css/", serveAsset)
	mux.Handle("GET /js/", serveAsset)
	mux.Handle("GET /wasm/", serveAsset)
	mux.Handle("GET /favicon.ico", serveAsset)
}

