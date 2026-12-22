package api

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const (
	// DefaultMaxBodyBytes limits standard JSON requests (1 MiB).
	DefaultMaxBodyBytes = 1 << 20
	// MaxNoteBodyBytes limits encrypted note upload / E2EE inbox payloads (20 MiB).
	MaxNoteBodyBytes = 20 << 20
	// GCMNonceBytes is the standard 96-bit AES-GCM nonce size.
	GCMNonceBytes = 12
)

type apiErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type apiErrorEnvelope struct {
	Error apiErrorBody `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apiErrorEnvelope{
		Error: apiErrorBody{
			Code:    code,
			Message: message,
		},
	})
}

var errPayloadTooLarge = errors.New("request body exceeds limit")

func decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errPayloadTooLarge
		}
		return err
	}
	// Ensure no extra trailing JSON tokens exist.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

// ParseTrustedProxies parses a comma-separated list of IP addresses or CIDR ranges
// (e.g. "127.0.0.1,::1,10.0.0.0/8") allowed to supply forwarded client IP headers.
func ParseTrustedProxies(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		v := strings.TrimSpace(item)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func compileTrustedProxies(entries []string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if p, err := netip.ParsePrefix(entry); err == nil {
				prefixes = append(prefixes, p)
			} else {
				log.Printf("warning: ignoring invalid TRUSTED_PROXIES CIDR %q: %v", entry, err)
			}
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		} else {
			log.Printf("warning: ignoring invalid TRUSTED_PROXIES IP %q: %v", entry, err)
		}
	}
	return prefixes
}

func isTrustedProxy(remoteHost string, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(remoteHost))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func clientIP(r *http.Request) string {
	return clientIPWithTrustedProxies(r, nil)
}

func clientIPWithTrustedProxies(r *http.Request, trusted []netip.Prefix) string {
	remoteHost := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remoteHost); err == nil && host != "" {
		remoteHost = host
	}
	if !isTrustedProxy(remoteHost, trusted) {
		return remoteHost
	}

	// Only trust forwarded client IP headers when the direct peer is an explicitly trusted proxy
	// (e.g. local cloudflared tunnel on 127.0.0.1 / ::1).
	if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
		if addr, err := netip.ParseAddr(cfIP); err == nil {
			return addr.Unmap().String()
		}
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		// Walk right-to-left skipping trusted proxy hops so a client-spoofed leftmost IP is ignored.
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			addr, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if !isTrustedProxy(addr.String(), trusted) {
				return addr.String()
			}
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if addr, err := netip.ParseAddr(xri); err == nil {
			return addr.Unmap().String()
		}
	}
	return remoteHost
}
