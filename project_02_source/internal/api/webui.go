package api

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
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
		w.Header().Add("Vary", "Accept-Encoding")
		if acceptsGzip(r) {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			gz := gzip.NewWriter(w)
			_, _ = gz.Write(raw)
			_ = gz.Close()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}
}

func acceptsGzip(r *http.Request) bool {
	if r.Method != http.MethodGet || r.Header.Get("Range") != "" {
		return false
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		segments := strings.Split(part, ";")
		enc := strings.TrimSpace(segments[0])
		if !strings.EqualFold(enc, "gzip") {
			continue
		}
		q := 1.0
		valid := true
		for _, param := range segments[1:] {
			kv := strings.SplitN(strings.TrimSpace(param), "=", 2)
			if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "q") {
				parsed, err := strconv.ParseFloat(strings.TrimSpace(kv[1]), 64)
				if err != nil || parsed < 0 || parsed > 1 {
					valid = false
					break
				}
				q = parsed
			}
		}
		if valid && q > 0 {
			return true
		}
	}
	return false
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	compress    bool
}

func (w *gzipResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	if code == http.StatusOK {
		w.compress = true
		w.Header().Del("Content-Length")
		w.Header().Set("Content-Encoding", "gzip")
		w.gz = gzip.NewWriter(w.ResponseWriter)
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *gzipResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.compress && w.gz != nil {
		return w.gz.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

func (w *gzipResponseWriter) Close() {
	if w.gz != nil {
		_ = w.gz.Close()
		w.gz = nil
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
		compressible := false
		switch strings.ToLower(path.Ext(cleanPath)) {
		case ".wasm":
			w.Header().Set("Content-Type", "application/wasm")
			w.Header().Set("Cache-Control", "public, no-cache")
			compressible = true
		case ".js", ".mjs":
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "public, no-cache")
			compressible = true
		case ".css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			w.Header().Set("Cache-Control", "public, no-cache")
			compressible = true
		}
		if compressible {
			w.Header().Add("Vary", "Accept-Encoding")
			if acceptsGzip(r) {
				gw := &gzipResponseWriter{ResponseWriter: w}
				defer gw.Close()
				fs.ServeHTTP(gw, r)
				return
			}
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

