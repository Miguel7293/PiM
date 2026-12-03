// Package secrets keeps API keys encrypted at rest with AES-256-GCM.
//
// Two files live in the data directory: secret.key (32 random bytes, the
// encryption key the user should back up separately) and secrets.json (the
// encrypted values). Each value has its own random nonce and is sealed with
// its name as associated data, so ciphertexts cannot be swapped between names.
//
// Files are written atomically (temporary file plus rename) with mode 0600.
// On Windows that mode only toggles the read-only attribute; access control
// there depends on the ACLs inherited from the data directory, so keep the
// directory inside the user's profile.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"

	"github.com/Miguel7293/PiM/internal/datadir"
)

const (
	keyFile     = "secret.key"
	pendingKey  = "secret.key.new"
	dataFile    = "secrets.json"
	keySize     = 32
	fileVersion = 1

	// MaxValueSize bounds a single secret; API keys are far smaller.
	MaxValueSize = 16 << 10
)

var (
	// ErrKeyMissing means secrets.json holds data but secret.key is gone.
	ErrKeyMissing = errors.New("encryption key is missing; restore secret.key from your backup")
	// ErrDecrypt means a value could not be authenticated: wrong key or tampered data.
	ErrDecrypt = errors.New("cannot decrypt secret: wrong key or tampered data")
	// ErrInvalidName means a name does not match ^[A-Z][A-Z0-9_]{0,63}$.
	ErrInvalidName = errors.New("invalid secret name: use 1-64 characters A-Z, 0-9 or _, starting with a letter")
	// ErrInvalidValue means a value is empty or larger than MaxValueSize.
	ErrInvalidValue = fmt.Errorf("invalid secret value: must be non-empty and at most %d bytes", MaxValueSize)
)

var namePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

type fileFormat struct {
	Version int               `json:"version"`
	Secrets map[string]string `json:"secrets"`
}

// Store is safe for concurrent use by multiple goroutines. It is not
// coordinated across processes.
type Store struct {
	mu      sync.RWMutex
	dir     string
	aead    cipher.AEAD
	entries map[string][]byte // name -> nonce || ciphertext
}

// Open loads or initializes the store in dir. Empty dir uses the user data
// directory. A new key is generated only when
// there is no encrypted data that it would orphan.
func Open(dir string) (*Store, error) {
	if dir == "" {
		var err error
		dir, err = datadir.Resolve()
		if err != nil {
			return nil, fmt.Errorf("resolve secrets directory: %w", err)
		}
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve secrets directory: %w", err)
	}
	if err = os.MkdirAll(absolute, 0o700); err != nil {
		return nil, fmt.Errorf("create secrets directory: %w", err)
	}
	s := &Store{dir: absolute}
	if s.entries, err = s.readEntries(); err != nil {
		return nil, err
	}
	if err = s.finishPendingRotation(); err != nil {
		return nil, err
	}
	key, err := os.ReadFile(s.KeyPath())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if len(s.entries) > 0 {
			return nil, ErrKeyMissing
		}
		if key, err = newKey(); err != nil {
			return nil, err
		}
		if err = writeAtomic(s.KeyPath(), key); err != nil {
			return nil, fmt.Errorf("write encryption key: %w", err)
		}
	case err != nil:
		return nil, fmt.Errorf("read encryption key: %w", err)
	}
	if s.aead, err = newAEAD(key); err != nil {
		return nil, err
	}
	return s, nil
}

// KeyPath is the encryption key file the user should back up.
func (s *Store) KeyPath() string { return filepath.Join(s.dir, keyFile) }

func (s *Store) dataPath() string { return filepath.Join(s.dir, dataFile) }

// String never includes values.
func (s *Store) String() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fmt.Sprintf("secrets.Store(%s, %d secrets)", s.dir, len(s.entries))
}

// GoString keeps %#v from dumping the internal state.
func (s *Store) GoString() string { return s.String() }

// Set encrypts and stores value under name, replacing any previous value.
func (s *Store) Set(name, value string) error {
	if !namePattern.MatchString(name) {
		return ErrInvalidName
	}
	if value == "" || len(value) > MaxValueSize {
		return ErrInvalidValue
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sealed, err := seal(s.aead, name, []byte(value))
	if err != nil {
		return err
	}
	next := cloneEntries(s.entries)
	next[name] = sealed
	if err = s.writeEntries(next); err != nil {
		return err
	}
	s.entries = next
	return nil
}

// Get returns the decrypted value and whether name exists.
func (s *Store) Get(name string) (string, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sealed, ok := s.entries[name]
	if !ok {
		return "", false, nil
	}
	plain, err := open(s.aead, name, sealed)
	if err != nil {
		return "", true, fmt.Errorf("secret %s: %w", name, err)
	}
	return string(plain), true, nil
}

// Delete removes name; deleting a missing name is not an error.
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[name]; !ok {
		return nil
	}
	next := cloneEntries(s.entries)
	delete(next, name)
	if err := s.writeEntries(next); err != nil {
		return err
	}
	s.entries = next
	return nil
}

// Names lists stored secret names in order, never their values.
func (s *Store) Names() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.entries))
	for name := range s.entries {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Getenv returns the stored secret for name, or os.Getenv(name) when there is
// none. It matches models.RegistryOptions.Getenv. A stored secret that cannot
// be decrypted yields "" rather than silently using a different key from the
// environment.
func (s *Store) Getenv(name string) string {
	value, ok, err := s.Get(name)
	if !ok {
		return os.Getenv(name)
	}
	if err != nil {
		return ""
	}
	return value
}

// Rotate replaces the encryption key and re-encrypts every value. The new key
// is staged as secret.key.new before secrets.json is replaced, so an
// interrupted rotation is completed or rolled back by the next Open.
func (s *Store) Rotate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := newKey()
	if err != nil {
		return err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return err
	}
	next := make(map[string][]byte, len(s.entries))
	for name, sealed := range s.entries {
		plain, err := open(s.aead, name, sealed)
		if err != nil {
			return fmt.Errorf("rotate: secret %s: %w", name, err)
		}
		next[name], err = seal(aead, name, plain)
		clear(plain)
		if err != nil {
			return fmt.Errorf("rotate: %w", err)
		}
	}
	pending := filepath.Join(s.dir, pendingKey)
	if err = writeAtomic(pending, key); err != nil {
		return fmt.Errorf("rotate: stage new key: %w", err)
	}
	if err = s.writeEntries(next); err != nil {
		_ = os.Remove(pending)
		return fmt.Errorf("rotate: %w", err)
	}
	if err = os.Rename(pending, s.KeyPath()); err != nil {
		return fmt.Errorf("rotate: install new key: %w", err)
	}
	s.aead, s.entries = aead, next
	return nil
}

// finishPendingRotation resolves a rotation interrupted between writing
// secrets.json and installing the new key: whichever key authenticates the
// data wins.
func (s *Store) finishPendingRotation() error {
	pending := filepath.Join(s.dir, pendingKey)
	newKeyBytes, err := os.ReadFile(pending)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read staged key: %w", err)
	}
	if len(s.entries) > 0 {
		if aead, err := newAEAD(newKeyBytes); err == nil && s.decryptsAll(aead) {
			if err = os.Rename(pending, s.KeyPath()); err != nil {
				return fmt.Errorf("install staged key: %w", err)
			}
			return nil
		}
	}
	if err = os.Remove(pending); err != nil {
		return fmt.Errorf("discard staged key: %w", err)
	}
	return nil
}

func (s *Store) decryptsAll(aead cipher.AEAD) bool {
	for name, sealed := range s.entries {
		plain, err := open(aead, name, sealed)
		if err != nil {
			return false
		}
		clear(plain)
	}
	return true
}

func (s *Store) readEntries() (map[string][]byte, error) {
	raw, err := os.ReadFile(s.dataPath())
	if errors.Is(err, fs.ErrNotExist) {
		return map[string][]byte{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read secrets file: %w", err)
	}
	var file fileFormat
	if err = json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("parse secrets file: %w", err)
	}
	if file.Version != fileVersion {
		return nil, fmt.Errorf("unsupported secrets file version %d", file.Version)
	}
	entries := make(map[string][]byte, len(file.Secrets))
	for name, encoded := range file.Secrets {
		if !namePattern.MatchString(name) {
			return nil, fmt.Errorf("secrets file: %w", ErrInvalidName)
		}
		sealed, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("secrets file: secret %s is not valid base64", name)
		}
		entries[name] = sealed
	}
	return entries, nil
}

func (s *Store) writeEntries(entries map[string][]byte) error {
	file := fileFormat{Version: fileVersion, Secrets: make(map[string]string, len(entries))}
	for name, sealed := range entries {
		file.Secrets[name] = base64.StdEncoding.EncodeToString(sealed)
	}
	raw, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("encode secrets file: %w", err)
	}
	if err = writeAtomic(s.dataPath(), raw); err != nil {
		return fmt.Errorf("write secrets file: %w", err)
	}
	return nil
}

func newKey() ([]byte, error) {
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate encryption key: %w", err)
	}
	return key, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("encryption key must be %d bytes, found %d", keySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}
	return aead, nil
}

func seal(aead cipher.AEAD, name string, plain []byte) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plain)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return aead.Seal(nonce, nonce, plain, []byte(name)), nil
}

func open(aead cipher.AEAD, name string, sealed []byte) ([]byte, error) {
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrDecrypt
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ciphertext, []byte(name))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

func cloneEntries(entries map[string][]byte) map[string][]byte {
	next := make(map[string][]byte, len(entries)+1)
	for name, sealed := range entries {
		next[name] = sealed
	}
	return next
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once renamed
	// CreateTemp already uses mode 0600, which the rename preserves.
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
