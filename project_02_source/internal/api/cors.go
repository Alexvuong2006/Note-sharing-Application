package api

import (
	"net/http"
	"strings"
)

// ParseCORSOrigins splits a comma-separated CORS_ALLOWED_ORIGINS string into normalized origins.
func ParseCORSOrigins(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		origin := strings.TrimRight(strings.TrimSpace(p), "/")
		if origin != "" {
			out = append(out, origin)
		}
	}
	return out
}

func corsMiddleware(allowedOrigins []string, next http.Handler) http.Handler {
	if len(allowedOrigins) == 0 {
		return next
	}

	allowAll := false
	allowedSet := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		norm := strings.TrimRight(strings.TrimSpace(o), "/")
		if norm == "*" {
			allowAll = true
			continue
		}
		if norm != "" {
			allowedSet[strings.ToLower(norm)] = struct{}{}
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}

		w.Header().Add("Vary", "Origin")
		normOrigin := strings.ToLower(strings.TrimRight(origin, "/"))
		_, exactMatch := allowedSet[normOrigin]
		permitted := allowAll || exactMatch

		if !permitted {
			if r.Method == http.MethodOptions {
				writeError(w, http.StatusForbidden, "CORS_ORIGIN_DENIED", "origin is not allowed by CORS policy")
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		if allowAll {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept")
		w.Header().Set("Access-Control-Expose-Headers", "Retry-After")
		w.Header().Set("Access-Control-Max-Age", "600")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

