package sshclient

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// sessionNamePattern mirrors colabctl's SESSION_NAME_RE so the on-disk
// known_hosts.<session> / known_hosts.<session>.fp naming stays identical.
var sessionNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// volatileSessionFields mirrors _VOLATILE_SESSION_FIELDS from
// colabctl/client/tunnel.py: fields that `google-colab-cli` rewrites on every
// `colab sessions` call for the same live VM. Hashing them would drop a valid
// TOFU host key on every refresh.
var volatileSessionFields = map[string]struct{}{
	"token":            {},
	"token_expires_at": {},
	"expires_at":       {},
	"kernel_id":        {},
	"session_id":       {},
	"last_execution":   {},
	"running":          {},
}

// SessionEntryFingerprint returns the lowercase hex SHA-256 of the session
// entry with volatile fields removed, matching
// colabctl.client.tunnel.session_entry_fingerprint.
//
// It returns "" when raw is nil (or cannot be marshaled), which callers treat
// as "unknown fingerprint" and never as a host-key change.
func SessionEntryFingerprint(raw map[string]any) string {
	if raw == nil {
		return ""
	}
	stable := make(map[string]any, len(raw))
	for key, value := range raw {
		if _, volatile := volatileSessionFields[key]; volatile {
			continue
		}
		stable[key] = value
	}
	payload := any(raw)
	if len(stable) > 0 {
		payload = stable
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// HostKeyMismatchError reports that a TOFU-pinned host key differs from the
// key presented by the server.
type HostKeyMismatchError struct {
	Expected string
	Actual   string
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("sshclient: host key mismatch: expected %q, got %q", e.Expected, e.Actual)
}

// IsHostKeyMismatch reports whether err (or any wrapped error) is a
// *HostKeyMismatchError.
func IsHostKeyMismatch(err error) bool {
	var mismatch *HostKeyMismatchError
	return errors.As(err, &mismatch)
}

// TOFUStore pins the SSH host key per session (trust on first use) and tracks
// which session entry fingerprint the pinned key belongs to. It is safe for
// concurrent use.
type TOFUStore struct {
	mu       sync.Mutex
	stateDir string
	session  string
	keyPath  string
	fpPath   string
}

// NewTOFUStore creates a store backed by known_hosts.<session> and
// known_hosts.<session>.fp inside stateDir.
func NewTOFUStore(stateDir, sessionName string) (*TOFUStore, error) {
	if stateDir == "" {
		return nil, errors.New("sshclient: stateDir must not be empty")
	}
	if !sessionNamePattern.MatchString(sessionName) {
		return nil, fmt.Errorf("sshclient: invalid session name %q", sessionName)
	}
	dir := filepath.Clean(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("sshclient: create state dir: %w", err)
	}
	keyPath := filepath.Join(dir, "known_hosts."+sessionName)
	return &TOFUStore{
		stateDir: dir,
		session:  sessionName,
		keyPath:  keyPath,
		fpPath:   keyPath + ".fp",
	}, nil
}

// SyncFingerprint records fp in the sidecar and resets the cached host key
// only when the session entry provably changed. A missing sidecar while a
// known_hosts file already exists means the VM was tracked before the sidecar
// existed, so the first post-upgrade rotation resets it exactly once.
func (s *TOFUStore) SyncFingerprint(fp string) (reset bool, err error) {
	if fp == "" {
		return false, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var storedFP string
	if data, readErr := os.ReadFile(s.fpPath); readErr == nil {
		storedFP = strings.TrimSpace(string(data))
	}
	_, statErr := os.Stat(s.keyPath)
	keyFileExists := statErr == nil

	shouldReset := (storedFP != "" && storedFP != fp) || (storedFP == "" && keyFileExists)
	if shouldReset {
		if err := s.resetLocked(); err != nil {
			return false, err
		}
	}
	if err := atomicWriteFile(s.fpPath, []byte(fp+"\n"), 0o600); err != nil {
		return shouldReset, fmt.Errorf("sshclient: write fingerprint: %w", err)
	}
	return shouldReset, nil
}

// Reset removes the cached host key for the session, if present.
func (s *TOFUStore) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resetLocked()
}

func (s *TOFUStore) resetLocked() error {
	if err := os.Remove(s.keyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("sshclient: reset known_hosts: %w", err)
	}
	return nil
}

// HostKeyCallback returns an ssh.HostKeyCallback that pins the first host key
// it sees (persisted atomically with mode 0600), accepts the same key on
// subsequent calls, and rejects any different key with *HostKeyMismatchError.
func (s *TOFUStore) HostKeyCallback() ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if key == nil {
			return errors.New("sshclient: nil host key")
		}
		actual := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))

		s.mu.Lock()
		defer s.mu.Unlock()

		data, err := os.ReadFile(s.keyPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("sshclient: read known_hosts: %w", err)
			}
			if err := atomicWriteFile(s.keyPath, ssh.MarshalAuthorizedKey(key), 0o600); err != nil {
				return fmt.Errorf("sshclient: persist host key: %w", err)
			}
			return nil
		}
		stored := strings.TrimSpace(string(data))
		if stored == actual {
			return nil
		}
		return &HostKeyMismatchError{Expected: stored, Actual: actual}
	}
}

// atomicWriteFile writes data to a temporary file in the destination directory
// and renames it into place, preserving mode on the final file.
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
