package e2e

import (
	"context"
	"testing"

	"github.com/Miguel7293/PiM/internal/agents/recon"
)

func TestJuiceShopRecon(t *testing.T) {
	_, err := recon.Scan(context.Background(), "../../testdata/e2e/juice-shop")
	if err != nil {
		t.Fatal(err)
	}
}
