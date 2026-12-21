package recon_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Miguel7293/PiM/internal/findings"
)

func TestComposerFixtureFindsKnownAdvisories(t *testing.T) {
	ids, gaps := scanFixture(t, "../../../testdata/composer", "Packagist")
	want := []string{
		"guzzlehttp/guzzle@7.4.4 GHSA-25mq-v84q-4j7r",
		"guzzlehttp/psr7@2.4.0 GHSA-wxmh-65f7-jcvw",
		"phpunit/phpunit@5.6.2 GHSA-r7c9-c69m-rph8",
		"symfony/http-foundation@5.4.45 GHSA-mrqx-rp3w-jpjp",
	}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("findings = %v, want %v", ids, want)
	}
	wantGaps := []findings.Gap{{ComponentID: "dependency:composer:acme/internal@dev-main", Agent: "osint", Reason: "version is a range, not an exact version"}}
	if !reflect.DeepEqual(gaps, wantGaps) {
		t.Fatalf("gaps = %+v", gaps)
	}
}

func TestComposerMatchesMixedCaseAdvisory(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"osv.json":      `[{"id": "GHSA-test-mixd-case", "affected": [{"package": {"ecosystem": "Packagist", "name": "Vendor/Pkg"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}]}]`,
		"composer.json": `{"name": "acme/app", "require": {"Vendor/Pkg": "^1.0"}}`,
		"composer.lock": `{"packages": [{"name": "vendor/pkg", "version": "1.2.0"}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ids, gaps := scanFixture(t, dir, "Packagist")
	if want := []string{"vendor/pkg@1.2.0 GHSA-test-mixd-case"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("findings = %v, want %v (gaps %+v)", ids, want, gaps)
	}
}
