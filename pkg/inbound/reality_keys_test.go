package inbound

import (
	"testing"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
)

func TestFillContractReality(t *testing.T) {
	created := new(contract.RealityTransport)
	if err := fillContractReality(created); err != nil {
		t.Fatal(err)
	}
	if created.PrivateKey == "" || created.PublicKey == "" || created.MLDSA65Seed == "" || created.MLDSA65Verify == "" {
		t.Fatalf("new inbound lacks generated keys: %+v", created)
	}
	saved := *created
	saved.MLDSA65Verify = "stale"
	if err := fillContractReality(&saved); err != nil {
		t.Fatal(err)
	}
	if saved.PrivateKey != created.PrivateKey || saved.MLDSA65Seed != created.MLDSA65Seed || saved.MLDSA65Verify != created.MLDSA65Verify {
		t.Fatal("saving again changed the keys")
	}

	// An inbound that predates the seed is not given one.
	legacy := &contract.RealityTransport{PrivateKey: created.PrivateKey, PublicKey: created.PublicKey, MLDSA65Verify: "stale"}
	if err := fillContractReality(legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.MLDSA65Seed != "" || legacy.MLDSA65Verify != "" {
		t.Fatalf("existing inbound changed: %+v", legacy)
	}
	if err := fillContractReality(&contract.RealityTransport{PrivateKey: "x", MLDSA65Seed: "bad"}); err == nil {
		t.Fatal("invalid seed accepted")
	}
}
