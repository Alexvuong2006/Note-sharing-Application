package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"noteshare/internal/client"
	"noteshare/internal/e2ee"
)

// stdin is shared so that a second prompt does not lose input buffered by the first.
var stdin = bufio.NewReader(os.Stdin)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	// Global options may be configured via environment variables or command flags.
	defaultServer := envOrDefault("NOTESHARE_SERVER", "http://127.0.0.1:8080")
	defaultConfigDir := client.DefaultConfigDir()

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "register":
		err = runRegister(defaultServer, defaultConfigDir, args)
	case "login":
		err = runLogin(defaultServer, defaultConfigDir, args)
	case "logout":
		err = runLogout(defaultServer, defaultConfigDir, args)
	case "upload":
		err = runUpload(defaultServer, defaultConfigDir, args)
	case "download":
		err = runDownload(defaultServer, defaultConfigDir, args)
	case "send":
		err = runSend(defaultServer, defaultConfigDir, args)
	case "receive":
		err = runReceive(defaultServer, defaultConfigDir, args)
	case "list":
		err = runList(defaultServer, defaultConfigDir, args)
	case "share":
		err = runShare(defaultServer, defaultConfigDir, args)
	case "open":
		err = runOpen(defaultServer, defaultConfigDir, args)
	case "revoke":
		err = runRevoke(defaultServer, defaultConfigDir, args)
	case "delete":
		err = runDelete(defaultServer, defaultConfigDir, args)
	case "fingerprint":
		err = runFingerprint(defaultServer, defaultConfigDir, args)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`Note-Sharing Client CLI (AES-256-GCM + X25519 E2EE)

Usage:
  client <command> [flags] [arguments]

Commands:
  register  -u <user> [-p <pass>]                Register account & generate X25519 keypair
  login     -u <user> [-p <pass>] [--migrate]    Login and save JWT session locally
                                                 (--migrate upgrades an account made by an older version)
  logout                                         Revoke the session and delete it locally
  upload    [-p <pass>] <file_path>              Encrypt file with AES-256-GCM and upload
  download  [-p <pass>] [-o <out>] [--force] <note_id>
                                                 Download and decrypt a note
  send      --to <user> [-p <pass>] [--file] [--expire 24h] <note_id|file>
                                                 Send note via E2EE (X25519 + HKDF-SHA256)
  receive   [-p <pass>] [-o <out>] [--force] [--keep] [message_id]
                                                 List inbox or decrypt an E2EE message
  list      [--shares]                           List your uploaded notes (and share status)
  share     [-p <pass>] [--expire 24h] [--max-views 0] [--require-auth] <note_id>
                                                 Create a temporary share URL (#k=...)
  open      [-o <out>] [--force] <share_url>     Download & decrypt a note from a share URL
  revoke    <share_id>                           Revoke a temporary share link
  delete    <note_id>                            Delete one of your notes
  fingerprint [--accept-new] [username]          Show your X25519 key fingerprint & pin/verify peer Safety Number

Existing files are never replaced unless --force is given. Omit -p to type the password without
it being shown on screen or stored in the shell history.

Common flags (supported on every command):
  --server <url>        Server base URL (env: NOTESHARE_SERVER, default: http://127.0.0.1:8080)
  --config-dir <dir>    Local session & encrypted key dir (env: NOTESHARE_CONFIG_DIR)`)
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func resolvePassword(flagVal string) (string, error) {
	pw, _, err := readPassword(flagVal, "Password: ")
	return pw, err
}

// readPassword returns the password and whether it was typed at a terminal prompt.
func readPassword(flagVal, prompt string) (pw string, typed bool, err error) {
	if flagVal != "" {
		return flagVal, false, nil
	}
	if env := os.Getenv("NOTESHARE_PASSWORD"); env != "" {
		return env, false, nil
	}
	fmt.Fprint(os.Stderr, prompt)
	restore, isTerminal := disableEcho(os.Stdin)
	if isTerminal {
		// Ctrl+C must not leave the user's terminal with echo switched off.
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, os.Interrupt)
		done := make(chan struct{})
		go func() {
			select {
			case <-sigs:
				restore()
				fmt.Fprintln(os.Stderr)
				os.Exit(130)
			case <-done:
			}
		}()
		defer func() {
			signal.Stop(sigs)
			close(done)
			restore()
			fmt.Fprintln(os.Stderr)
		}()
	}
	line, err := stdin.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", isTerminal, fmt.Errorf("read password: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), isTerminal, nil
}

func runRegister(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	username := fs.String("u", "", "username (3-32 chars)")
	password := fs.String("p", "", "password (8-128 chars)")
	if err := fs.Parse(reorderArgs(args, nil)); err != nil {
		return err
	}
	if *username == "" && fs.NArg() > 0 {
		*username = fs.Arg(0)
	}
	if *username == "" {
		return fmt.Errorf("usage: client register -u <username> [-p <password>]")
	}
	pw, typed, err := readPassword(*password, "Password: ")
	if err != nil {
		return err
	}
	if typed {
		again, _, err := readPassword("", "Repeat password: ")
		if err != nil {
			return err
		}
		if again != pw {
			return fmt.Errorf("passwords do not match")
		}
	}

	c := client.New(*serverURL, *configDir)
	res, err := c.Register(*username, pw)
	if err != nil {
		return err
	}
	fmt.Printf("Registered user %q (id=%s)\n", res.Username, res.UserID)
	fmt.Printf("X25519 public key uploaded; encrypted private key saved to %s\n", client.PrivateKeyPath(*configDir, res.Username))
	if fp, fpErr := e2ee.KeyFingerprintBase64(res.PublicKey); fpErr == nil {
		fmt.Printf("X25519 key fingerprint: %s\n", fp)
	}
	return nil
}

func runLogin(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	username := fs.String("u", "", "username")
	password := fs.String("p", "", "password")
	migrate := fs.Bool("migrate", false, "upgrade an account created by an older version (sends the password to the server once)")
	if err := fs.Parse(reorderArgs(args, map[string]bool{"migrate": true})); err != nil {
		return err
	}
	if *username == "" && fs.NArg() > 0 {
		*username = fs.Arg(0)
	}
	if *username == "" {
		return fmt.Errorf("usage: client login -u <username> [-p <password>]")
	}
	pw, err := resolvePassword(*password)
	if err != nil {
		return err
	}

	c := client.New(*serverURL, *configDir)
	login := c.Login
	if *migrate {
		login = c.LoginMigrating
	}
	sess, err := login(*username, pw)
	if err != nil {
		return err
	}
	fmt.Printf("Logged in as %q (expires %s)\n", sess.Username, sess.ExpiresAt.Format(time.RFC3339))
	if sess.PublicKeyVerified {
		if fp, fpErr := e2ee.KeyFingerprintBase64(sess.PublicKey); fpErr == nil {
			fmt.Printf("X25519 key fingerprint: %s\n", fp)
		}
	}
	return nil
}

func runLogout(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	if err := fs.Parse(reorderArgs(args, nil)); err != nil {
		return err
	}
	if err := client.New(*serverURL, *configDir).Logout(); err != nil {
		return err
	}
	fmt.Println("Logged out; the session token has been revoked.")
	return nil
}

func runUpload(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	password := fs.String("p", "", "account password (to derive master_key)")
	if err := fs.Parse(reorderArgs(args, nil)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: client upload [-p <password>] <file_path>")
	}
	pw, err := resolvePassword(*password)
	if err != nil {
		return err
	}

	c := client.New(*serverURL, *configDir)
	meta, err := c.UploadFile(fs.Arg(0), pw)
	if err != nil {
		return err
	}
	fmt.Printf("Uploaded encrypted note: id=%s filename=%q ciphertext_bytes=%d\n", meta.NoteID, meta.Filename, meta.SizeBytes)
	return nil
}

func runDownload(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	password := fs.String("p", "", "account password (to derive master_key)")
	outPath := fs.String("o", "", "output file path (default: original filename)")
	force := fs.Bool("force", false, "replace the output file if it already exists")
	if err := fs.Parse(reorderArgs(args, map[string]bool{"force": true})); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: client download [-p <password>] [-o <output_path>] [--force] <note_id>")
	}
	pw, err := resolvePassword(*password)
	if err != nil {
		return err
	}

	c := client.New(*serverURL, *configDir)
	c.Overwrite = *force
	savedPath, err := c.DownloadNote(fs.Arg(0), pw, *outPath)
	if err != nil {
		return err
	}
	fmt.Printf("Decrypted and saved note to %s\n", savedPath)
	return nil
}

func runSend(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	recipient := fs.String("to", "", "recipient username")
	password := fs.String("p", "", "account password (required when sending an uploaded note_id)")
	isFile := fs.Bool("file", false, "treat argument as a local file path instead of a note_id")
	expireStr := fs.String("expire", "", "optional expiration duration (e.g. 1h, 24h)")
	expectFP := fs.String("expect-fingerprint", "", "optional recipient X25519 key fingerprint to enforce before encrypting")
	if err := fs.Parse(reorderArgs(args, map[string]bool{"file": true})); err != nil {
		return err
	}
	if *recipient == "" || fs.NArg() < 1 {
		return fmt.Errorf("usage: client send --to <username> [-p <password>] [--file] [--expire 24h] [--expect-fingerprint <fp>] <note_id|file_path>")
	}

	var ttl time.Duration
	if *expireStr != "" {
		d, err := time.ParseDuration(*expireStr)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid --expire duration %q", *expireStr)
		}
		ttl = d
	}

	c := client.New(*serverURL, *configDir)
	var (
		meta client.InboxItemMeta
		err  error
	)
	if *isFile {
		meta, err = c.SendFileE2EEWithExpectedFingerprint(fs.Arg(0), *recipient, ttl, *expectFP)
	} else {
		pw, pwErr := resolvePassword(*password)
		if pwErr != nil {
			return pwErr
		}
		meta, err = c.SendNoteE2EEWithExpectedFingerprint(fs.Arg(0), *recipient, pw, ttl, *expectFP)
	}
	if err != nil {
		return err
	}
	if meta.RecipientKeyIsNew {
		fmt.Fprintf(os.Stderr, "Note: first message to %q, so their key %s was pinned without verification.\n"+
			"      Compare it with them over another channel: client fingerprint %s\n",
			meta.RecipientUsername, meta.RecipientFingerprint, *recipient)
	}
	fmt.Printf("Sent E2EE note to %q: message_id=%s filename=%q bytes=%d\n", meta.RecipientUsername, meta.MessageID, meta.Filename, meta.SizeBytes)
	return nil
}

func runReceive(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("receive", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	password := fs.String("p", "", "account password (to unlock X25519 private key)")
	outPath := fs.String("o", "", "output file path (default: original filename)")
	force := fs.Bool("force", false, "replace the output file if it already exists")
	keep := fs.Bool("keep", false, "keep message on server after decrypting")
	if err := fs.Parse(reorderArgs(args, map[string]bool{"keep": true, "force": true})); err != nil {
		return err
	}

	c := client.New(*serverURL, *configDir)
	c.Overwrite = *force
	if fs.NArg() == 0 {
		items, err := c.ListInbox()
		if err != nil {
			return err
		}
		if len(items) == 0 {
			fmt.Println("Inbox is empty.")
			return nil
		}
		for _, item := range items {
			exp := "never"
			if item.ExpiresAt != nil {
				exp = item.ExpiresAt.Format(time.RFC3339)
			}
			fmt.Printf("%s  from=%-12s  file=%-24s  bytes=%d  expires=%s\n",
				item.MessageID, item.SenderUsername, client.SafeDisplay(item.Filename), item.SizeBytes, exp)
		}
		return nil
	}

	pw, err := resolvePassword(*password)
	if err != nil {
		return err
	}
	savedPath, err := c.ReceiveInbox(fs.Arg(0), pw, *outPath, !*keep)
	if savedPath != "" {
		fmt.Printf("Decrypted E2EE message and saved to %s\n", savedPath)
	}
	return err
}

func runList(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	showShares := fs.Bool("shares", false, "include share links for each note")
	if err := fs.Parse(reorderArgs(args, map[string]bool{"shares": true})); err != nil {
		return err
	}
	c := client.New(*serverURL, *configDir)
	notes, err := c.ListNotes()
	if err != nil {
		return err
	}
	if len(notes) == 0 {
		fmt.Println("No notes found.")
		return nil
	}
	for _, n := range notes {
		fmt.Printf("%s  file=%-24s  bytes=%-8d  active_shares=%d  created=%s\n",
			n.NoteID, client.SafeDisplay(n.Filename), n.SizeBytes, n.ActiveShares, n.CreatedAt.Format(time.RFC3339))
		if *showShares || n.ActiveShares > 0 {
			shares, err := c.ListShares(n.NoteID)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  warning: failed to load shares for %s: %v\n", n.NoteID, err)
				continue
			}
			for _, sh := range shares {
				status := "active"
				if sh.Revoked {
					status = "revoked"
				} else if !sh.Active {
					status = "expired"
				}
				viewsStr := fmt.Sprintf("%d/unlimited", sh.ViewCount)
				if sh.MaxViews > 0 {
					viewsStr = fmt.Sprintf("%d/%d", sh.ViewCount, sh.MaxViews)
				}
				fmt.Printf("  share=%s  status=%s  views=%s  require_auth=%v  expires=%s\n",
					sh.ShareID, status, viewsStr, sh.RequireAuth, sh.ExpiresAt.Format(time.RFC3339))
			}
		}
	}
	return nil
}

func runShare(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	password := fs.String("p", "", "account password (to unwrap note_key)")
	expireStr := fs.String("expire", "24h", "expiration duration (e.g. 10m, 24h)")
	maxViews := fs.Int("max-views", 0, "maximum views (0 = unlimited)")
	requireAuth := fs.Bool("require-auth", false, "require JWT authentication to open link")
	if err := fs.Parse(reorderArgs(args, map[string]bool{"require-auth": true})); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: client share [-p <password>] [--expire 24h] [--max-views 0] [--require-auth] <note_id>")
	}
	ttl, err := time.ParseDuration(*expireStr)
	if err != nil || ttl <= 0 {
		return fmt.Errorf("invalid --expire duration %q", *expireStr)
	}
	pw, err := resolvePassword(*password)
	if err != nil {
		return err
	}
	c := client.New(*serverURL, *configDir)
	meta, err := c.CreateShare(fs.Arg(0), pw, ttl, *maxViews, *requireAuth)
	if err != nil {
		return err
	}
	fmt.Printf("Share URL: %s\n", meta.ShareURL)
	fmt.Printf("Share ID:  %s (expires=%s, max_views=%d, require_auth=%v)\n",
		meta.ShareID, meta.ExpiresAt.Format(time.RFC3339), meta.MaxViews, meta.RequireAuth)
	return nil
}

func runOpen(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	outPath := fs.String("o", "", "output file path (default: original filename)")
	force := fs.Bool("force", false, "replace the output file if it already exists")
	if err := fs.Parse(reorderArgs(args, map[string]bool{"force": true})); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: client open [-o <out>] [--force] <share_url>")
	}
	c := client.New(*serverURL, *configDir)
	c.Overwrite = *force
	savedPath, err := c.OpenShareURL(fs.Arg(0), *outPath)
	if err != nil {
		return err
	}
	fmt.Printf("Decrypted shared note and saved to %s\n", savedPath)
	return nil
}

func runRevoke(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	if err := fs.Parse(reorderArgs(args, nil)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: client revoke <share_id>")
	}
	c := client.New(*serverURL, *configDir)
	if err := c.RevokeShare(fs.Arg(0)); err != nil {
		return err
	}
	fmt.Printf("Revoked share link %s\n", fs.Arg(0))
	return nil
}

func runDelete(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	if err := fs.Parse(reorderArgs(args, nil)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: client delete <note_id>")
	}
	c := client.New(*serverURL, *configDir)
	if err := c.DeleteNote(fs.Arg(0)); err != nil {
		return err
	}
	fmt.Printf("Deleted note %s\n", fs.Arg(0))
	return nil
}

func runFingerprint(defaultServer, defaultConfigDir string, args []string) error {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	serverURL := fs.String("server", defaultServer, "server base URL")
	configDir := fs.String("config-dir", defaultConfigDir, "local config directory")
	acceptNew := fs.Bool("accept-new", false, "accept and overwrite a changed peer key pin after out-of-band verification")
	if err := fs.Parse(reorderArgs(args, map[string]bool{"accept-new": true})); err != nil {
		return err
	}
	peer := ""
	if fs.NArg() > 0 {
		peer = fs.Arg(0)
	}
	c := client.New(*serverURL, *configDir)
	user, ownFP, peerFP, safetyNum, err := c.GetKeyFingerprintsWithOptions(peer, *acceptNew)
	if err != nil {
		return err
	}
	fmt.Printf("Your X25519 fingerprint (%s): %s\n", user, ownFP)
	if peer != "" {
		fmt.Printf("Peer X25519 fingerprint (%s): %s\n", peer, peerFP)
		fmt.Printf("Mutual Safety Number (%s <-> %s): %s\n", user, peer, safetyNum)
		if *acceptNew {
			fmt.Printf("Updated local pin for %s; subsequent sends will enforce this new key.\n", peer)
		} else {
			fmt.Printf("Pinned %s's key locally; subsequent sends will reject any key change.\n", peer)
		}
	}
	return nil
}

// reorderArgs moves flag tokens ahead of positional arguments so users can write
// either "send --to bob <id>" or "send <id> --to bob".
func reorderArgs(args []string, boolFlags map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") {
				name := strings.TrimLeft(arg, "-")
				if !boolFlags[name] && i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
		} else {
			positional = append(positional, arg)
		}
	}
	return append(flags, positional...)
}
