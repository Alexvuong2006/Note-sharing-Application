package client

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
)

// ErrOutputExists is returned when an explicitly requested output file already exists and
// Client.Overwrite is false.
var ErrOutputExists = errors.New("client: output file already exists")

const maxOutputNameBytes = 200

// Device names that Windows reserves in every directory, with or without an extension.
var windowsReservedNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true, "conin$": true, "conout$": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// sanitizeOutputFilename turns a filename chosen by another user (or by the server) into a plain
// name that is safe in the current directory on both Unix and Windows. It drops directories and
// invisible characters, replaces characters Windows forbids (":" would open an NTFS alternate
// data stream), and defuses reserved device names. Unusable names become fallbackID.
func sanitizeOutputFilename(filename, fallbackID string) string {
	if name := cleanFilename(filename); name != "" {
		return name
	}
	// fallbackID may come from the server too, so it gets the same treatment.
	if name := cleanFilename(fallbackID); name != "" {
		return name
	}
	return "note.bin"
}

func cleanFilename(filename string) string {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(filename), "\\", "/"))
	base = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar:
			return -1
		case strings.ContainsRune(`<>:"|?*/`, r):
			return '_'
		}
		return r
	}, base)
	base = trimNameEnd(strings.TrimSpace(base))
	if strings.Trim(base, "_") == "" {
		return ""
	}
	// A sender must not be able to drop a hidden configuration file such as .env or .gitconfig.
	if strings.HasPrefix(base, ".") {
		base = "_" + base
	}
	stem, _, _ := strings.Cut(base, ".")
	if windowsReservedNames[strings.ToLower(strings.TrimSpace(stem))] {
		base = "_" + base
	}
	if len(base) > maxOutputNameBytes {
		ext := filepath.Ext(base)
		if len(ext) > 20 {
			ext = ""
		}
		// The cut can expose a dot or space that used to be in the middle of the name.
		base = trimNameEnd(strings.ToValidUTF8(base[:maxOutputNameBytes-len(ext)], "") + ext)
	}
	return base
}

// trimNameEnd removes trailing dots and spaces. Windows drops them silently, which could turn
// "x.exe." into "x.exe".
func trimNameEnd(name string) string {
	return strings.TrimRightFunc(name, func(r rune) bool { return r == '.' || unicode.IsSpace(r) })
}

// SafeDisplay removes control and invisible formatting characters from text supplied by other
// users, so a crafted filename cannot send escape sequences to the terminal.
func SafeDisplay(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
}

// prepareOutputPath checks an explicit output path before anything is fetched. Failing late
// would waste a view of a limited share link.
func (c *Client) prepareOutputPath(outPath string) error {
	if strings.TrimSpace(outPath) == "" {
		return nil
	}
	info, err := os.Stat(outPath)
	if errors.Is(err, os.ErrNotExist) && !c.Overwrite {
		// Stat follows symlinks, so it reports a dangling one as missing, but createFile refuses it.
		if _, lstatErr := os.Lstat(outPath); lstatErr == nil {
			return fmt.Errorf("%w: %s (use --force to replace it)", ErrOutputExists, outPath)
		}
	}
	switch {
	case err == nil && info.IsDir():
		return fmt.Errorf("client: output path %s is a directory", outPath)
	case err == nil && !c.Overwrite:
		return fmt.Errorf("%w: %s (use --force to replace it)", ErrOutputExists, outPath)
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("client: check output path: %w", err)
	}
	if dir := filepath.Dir(outPath); dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("client: create output dir: %w", err)
		}
	}
	return nil
}

// writeOutput saves decrypted data and returns the path used. An existing file is never replaced
// unless c.Overwrite is set: an explicit outPath fails with ErrOutputExists, while a name taken
// from the note gets a " (1)", " (2)", ... suffix.
func (c *Client) writeOutput(outPath, filename, fallbackID string, data []byte) (string, error) {
	explicit := strings.TrimSpace(outPath) != ""
	if !explicit {
		outPath = sanitizeOutputFilename(filename, fallbackID)
	}
	if c.Overwrite {
		if err := replaceFile(outPath, data); err != nil {
			return "", err
		}
		return outPath, nil
	}

	ext := filepath.Ext(outPath)
	stem := strings.TrimSuffix(outPath, ext)
	candidate := outPath
	for i := 1; ; i++ {
		err := createFile(candidate, data)
		if err == nil {
			return candidate, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("client: write file %s: %w", candidate, err)
		}
		if explicit || i > 999 {
			return "", fmt.Errorf("%w: %s (use --force to replace it)", ErrOutputExists, candidate)
		}
		candidate = fmt.Sprintf("%s (%d)%s", stem, i, ext)
	}
}

// createFile writes a new file and flushes it to disk. O_EXCL makes "does not exist yet" atomic
// and refuses to follow a symlink planted at that name.
func createFile(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return finishFile(f, data)
}

// replaceFile writes a temporary file next to name and renames it over name, so a failed write
// leaves the old content intact.
func replaceFile(name string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".noteshare-*.tmp")
	if err != nil {
		return fmt.Errorf("client: create temporary file: %w", err)
	}
	if err := finishFile(f, data); err != nil {
		return fmt.Errorf("client: write file %s: %w", name, err)
	}
	if err := os.Rename(f.Name(), name); err != nil {
		_ = os.Remove(f.Name())
		return fmt.Errorf("client: replace file %s: %w", name, err)
	}
	return nil
}

// finishFile writes, syncs and closes f, removing it if any step fails.
func finishFile(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
