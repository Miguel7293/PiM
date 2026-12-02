package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const sampleValue = "sk-ant-very-secret-value-123"

func openT(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

func readFile(t *testing.T, s *Store) fileFormat {
	t.Helper()
	raw, err := os.ReadFile(s.dataPath())
	if err != nil {
		t.Fatal(err)
	}
	var f fileFormat
	if err = json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func writeFile(t *testing.T, s *Store, f fileFormat) {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(s.dataPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRoundTripAndPersistence(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	if err := s.Set("ANTHROPIC_API_KEY", sampleValue); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("NVD_API_KEY", "nvd"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("OPENAI_API_KEY", "oa"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("OPENAI_API_KEY"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("NOT_THERE"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}

	reopened := openT(t, dir)
	if got, want := reopened.Names(), []string{"ANTHROPIC_API_KEY", "NVD_API_KEY"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Names = %v, want %v", got, want)
	}
	got, ok, err := reopened.Get("ANTHROPIC_API_KEY")
	if err != nil || !ok || got != sampleValue {
		t.Fatalf("Get = %q, %v, %v", got, ok, err)
	}
	if _, ok, err = reopened.Get("OPENAI_API_KEY"); ok || err != nil {
		t.Fatalf("deleted secret still present: %v %v", ok, err)
	}
}

func TestFileHasNoPlaintext(t *testing.T) {
	s := openT(t, t.TempDir())
	if err := s.Set("ANTHROPIC_API_KEY", sampleValue); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.dataPath())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(sampleValue)) || bytes.Contains(raw, []byte("very-secret")) {
		t.Fatalf("secrets.json contains the plaintext value: %s", raw)
	}
	key, err := os.ReadFile(s.KeyPath())
	if err != nil || len(key) != keySize {
		t.Fatalf("key file: %d bytes, %v", len(key), err)
	}
}

func TestSwappedCiphertextsFail(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	_ = s.Set("A_KEY", "value-a")
	_ = s.Set("B_KEY", "value-b")
	f := readFile(t, s)
	f.Secrets["A_KEY"], f.Secrets["B_KEY"] = f.Secrets["B_KEY"], f.Secrets["A_KEY"]
	writeFile(t, s, f)

	reopened := openT(t, dir)
	for _, name := range []string{"A_KEY", "B_KEY"} {
		if _, _, err := reopened.Get(name); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("Get(%s) after swap: %v, want ErrDecrypt", name, err)
		}
	}
}

func TestTamperedByteFails(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	_ = s.Set("A_KEY", sampleValue)
	sealed := append([]byte(nil), s.entries["A_KEY"]...)
	sealed[len(sealed)-1] ^= 0x01
	f := readFile(t, s)
	f.Secrets["A_KEY"] = encode(sealed)
	writeFile(t, s, f)

	if _, _, err := openT(t, dir).Get("A_KEY"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered: %v, want ErrDecrypt", err)
	}
}

func TestWrongKeyFails(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	_ = s.Set("A_KEY", sampleValue)
	if err := os.WriteFile(s.KeyPath(), bytes.Repeat([]byte{7}, keySize), 0o600); err != nil {
		t.Fatal(err)
	}
	reopened := openT(t, dir)
	if _, _, err := reopened.Get("A_KEY"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong key: %v, want ErrDecrypt", err)
	}
	if got := reopened.Getenv("A_KEY"); got != "" {
		t.Fatalf("Getenv with wrong key = %q, want empty", got)
	}
}

func TestMissingKeyWithDataFails(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	_ = s.Set("A_KEY", sampleValue)
	if err := os.Remove(s.KeyPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("Open without key: %v, want ErrKeyMissing", err)
	}
	if _, err := os.Stat(filepath.Join(dir, keyFile)); !os.IsNotExist(err) {
		t.Fatalf("a new key was created: %v", err)
	}
}

func TestRotate(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	_ = s.Set("A_KEY", "value-a")
	_ = s.Set("B_KEY", "value-b")
	oldKey, _ := os.ReadFile(s.KeyPath())
	if err := s.Rotate(); err != nil {
		t.Fatal(err)
	}
	newKey, _ := os.ReadFile(s.KeyPath())
	if bytes.Equal(oldKey, newKey) {
		t.Fatal("key did not change")
	}
	if _, err := os.Stat(filepath.Join(dir, pendingKey)); !os.IsNotExist(err) {
		t.Fatalf("staged key left behind: %v", err)
	}
	for _, store := range []*Store{s, openT(t, dir)} {
		for name, want := range map[string]string{"A_KEY": "value-a", "B_KEY": "value-b"} {
			if got, _, err := store.Get(name); err != nil || got != want {
				t.Fatalf("after rotate Get(%s) = %q, %v", name, got, err)
			}
		}
	}
}

func TestInterruptedRotationRecovers(t *testing.T) {
	// Simulate a crash after secrets.json was re-encrypted but before the
	// staged key replaced secret.key.
	dir := t.TempDir()
	s := openT(t, dir)
	_ = s.Set("A_KEY", "value-a")
	oldKey, _ := os.ReadFile(s.KeyPath())
	if err := s.Rotate(); err != nil {
		t.Fatal(err)
	}
	newKey, _ := os.ReadFile(s.KeyPath())
	_ = os.WriteFile(filepath.Join(dir, pendingKey), newKey, 0o600)
	_ = os.WriteFile(s.KeyPath(), oldKey, 0o600)

	reopened := openT(t, dir)
	if got, _, err := reopened.Get("A_KEY"); err != nil || got != "value-a" {
		t.Fatalf("after recovery Get = %q, %v", got, err)
	}
	if key, _ := os.ReadFile(s.KeyPath()); !bytes.Equal(key, newKey) {
		t.Fatal("staged key was not installed")
	}

	// A staged key that does not match the data is discarded.
	_ = os.WriteFile(filepath.Join(dir, pendingKey), bytes.Repeat([]byte{9}, keySize), 0o600)
	if got, _, err := openT(t, dir).Get("A_KEY"); err != nil || got != "value-a" {
		t.Fatalf("after discard Get = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, pendingKey)); !os.IsNotExist(err) {
		t.Fatalf("mismatched staged key kept: %v", err)
	}
}

func TestGetenv(t *testing.T) {
	t.Setenv("PIM_TEST_ONLY_ENV", "from-env")
	t.Setenv("PIM_TEST_BOTH", "from-env")
	s := openT(t, t.TempDir())
	_ = s.Set("PIM_TEST_BOTH", "from-store")
	if got := s.Getenv("PIM_TEST_BOTH"); got != "from-store" {
		t.Fatalf("Getenv both = %q", got)
	}
	if got := s.Getenv("PIM_TEST_ONLY_ENV"); got != "from-env" {
		t.Fatalf("Getenv env = %q", got)
	}
	var _ func(string) string = s.Getenv
}

func TestValidation(t *testing.T) {
	s := openT(t, t.TempDir())
	for _, name := range []string{"", "lower", "1ABC", "A-B", "A" + strings.Repeat("B", 64)} {
		if err := s.Set(name, "v"); !errors.Is(err, ErrInvalidName) {
			t.Fatalf("Set(%q): %v, want ErrInvalidName", name, err)
		}
	}
	if err := s.Set("A"+strings.Repeat("B", 63), "v"); err != nil {
		t.Fatalf("64-char name rejected: %v", err)
	}
	for _, value := range []string{"", strings.Repeat("x", MaxValueSize+1)} {
		if err := s.Set("OK_NAME", value); !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("Set value len %d: %v, want ErrInvalidValue", len(value), err)
		}
	}
}

func TestNoValueLeaks(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	_ = s.Set("A_KEY", sampleValue)
	var errs []error
	errs = append(errs, s.Set(sampleValue, sampleValue)) // value pasted as name
	errs = append(errs, s.Set("A_KEY", sampleValue+strings.Repeat("x", MaxValueSize)))
	_ = os.WriteFile(s.KeyPath(), bytes.Repeat([]byte{1}, keySize), 0o600)
	wrong := openT(t, dir)
	_, _, err := wrong.Get("A_KEY")
	errs = append(errs, err, wrong.Rotate())
	_ = os.Remove(s.KeyPath())
	_, err = Open(dir)
	errs = append(errs, err)

	for i, err := range errs {
		if err == nil {
			t.Fatalf("case %d: expected an error", i)
		}
		if strings.Contains(err.Error(), sampleValue) || strings.Contains(err.Error(), "very-secret") {
			t.Fatalf("case %d: error leaks value: %v", i, err)
		}
	}
	for _, text := range []string{s.String(), fmt.Sprintf("%v %+v %#v", s, s, s)} {
		if strings.Contains(text, sampleValue) {
			t.Fatalf("formatting leaks value: %s", text)
		}
	}
	if raw, _ := json.Marshal(s); bytes.Contains(raw, []byte(sampleValue)) {
		t.Fatalf("JSON leaks value: %s", raw)
	}
}

func TestOpenDefaultsToDataDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PIM_DATA_DIR", dir)
	s := openT(t, "")
	if want := filepath.Join(dir, keyFile); s.KeyPath() != want {
		t.Fatalf("KeyPath = %s, want %s", s.KeyPath(), want)
	}
}

func TestConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	s := openT(t, dir)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("KEY_%d", i)
			for j := range 5 {
				if err := s.Set(name, fmt.Sprintf("v%d", j)); err != nil {
					t.Error(err)
					return
				}
				if _, _, err := s.Get(name); err != nil {
					t.Error(err)
				}
				_ = s.Names()
				_ = s.Getenv(name)
			}
			if i%4 == 0 {
				if err := s.Rotate(); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	reopened := openT(t, dir)
	if n := len(reopened.Names()); n != 16 {
		t.Fatalf("Names after concurrent writes = %d, want 16", n)
	}
	for i := range 16 {
		name := fmt.Sprintf("KEY_%d", i)
		if got, _, err := reopened.Get(name); err != nil || got != "v4" {
			t.Fatalf("Get(%s) = %q, %v", name, got, err)
		}
	}
}

func encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
