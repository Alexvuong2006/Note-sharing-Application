package client

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type pinnedPeerEntry struct {
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

func (e pinnedPeerEntry) matches(pubRaw []byte) bool {
	pinned, err := decodeBase64Flexible(e.PublicKey)
	return err == nil && subtle.ConstantTimeCompare(pinned, pubRaw) == 1
}

func knownPeersPath(configDir string) string {
	return filepath.Join(configDir, "known_peers.json")
}

// normalizeServerURL maps equivalent spellings of a server address to one string. Loopback names
// are merged so that switching between 127.0.0.1 and localhost does not lose the pins.
func normalizeServerURL(raw string) string {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.ToLower(raw)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		host = "localhost"
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}
	return scheme + "://" + net.JoinHostPort(host, port) + strings.TrimRight(u.EscapedPath(), "/")
}

func peerPinKey(serverURL, peerUsername string) string {
	return normalizeServerURL(serverURL) + "|" + strings.ToLower(strings.TrimSpace(peerUsername))
}

// loadPins reads every pinned key. A missing file means no pins, but an unreadable or corrupt
// file is an error: treating it as empty would silently switch off key-change detection.
func (c *Client) loadPins() (map[string]pinnedPeerEntry, error) {
	pins := make(map[string]pinnedPeerEntry)
	path := knownPeersPath(c.ConfigDir)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return pins, nil
	}
	if err != nil {
		return nil, fmt.Errorf("client: read pinned keys: %w", err)
	}
	var stored map[string]pinnedPeerEntry
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("client: %s is corrupt, so key changes cannot be detected; restore it or delete it and verify fingerprints again: %w", path, err)
	}
	// Older versions used the server URL as typed, so normalize keys while loading.
	for key, entry := range stored {
		if server, peer, ok := cutLast(key, "|"); ok {
			key = peerPinKey(server, peer)
		}
		if prev, dup := pins[key]; dup && prev.PublicKey != entry.PublicKey {
			// Two different keys for one peer: match neither until the user re-verifies.
			entry = pinnedPeerEntry{Fingerprint: "conflicting pins"}
		}
		pins[key] = entry
	}
	return pins, nil
}

func cutLast(s, sep string) (before, after string, found bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

func (c *Client) loadPinnedPeer(serverURL, peerUsername string) (pinnedPeerEntry, bool, error) {
	pins, err := c.loadPins()
	if err != nil {
		return pinnedPeerEntry{}, false, err
	}
	entry, ok := pins[peerPinKey(serverURL, peerUsername)]
	return entry, ok, nil
}

func (c *Client) savePinnedPeer(serverURL, peerUsername string, pubRaw []byte, fp string) error {
	pins, err := c.loadPins()
	if err != nil {
		return err
	}
	pins[peerPinKey(serverURL, peerUsername)] = pinnedPeerEntry{
		PublicKey:   base64.RawURLEncoding.EncodeToString(pubRaw),
		Fingerprint: fp,
	}
	raw, err := json.MarshalIndent(pins, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.ConfigDir, 0o700); err != nil {
		return err
	}
	return replaceFile(knownPeersPath(c.ConfigDir), raw)
}
