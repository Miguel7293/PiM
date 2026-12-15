package recon_test

import (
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
