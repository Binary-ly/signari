package keys

import (
	"encoding/json"
	"sync"
	"testing"
)

func mustMakeKey(t *testing.T, alg Algorithm, state State) Key {
	t.Helper()
	k, err := Generate(NewKID(), alg)
	if err != nil {
		t.Fatalf("Generate(%s): %v", alg, err)
	}
	ks, err := WithState(k, state)
	if err != nil {
		t.Fatalf("WithState(%s): %v", state, err)
	}
	return ks
}

func TestSetAtomicSnapshotRotationAndRace(t *testing.T) {
	k1 := mustMakeKey(t, ES256, StateActive)
	k2 := mustMakeKey(t, RS256, StateActive)
	set, err := NewSet(k1, k2)
	if err != nil {
		t.Fatalf("NewSet: %v", err)
	}
	if got := set.Version(); got != 1 {
		t.Fatalf("initial Version() = %d, want 1", got)
	}
	raw1, err := set.MarshalJWKS()
	if err != nil || !json.Valid(raw1) {
		t.Fatalf("MarshalJWKS: err=%v valid=%v", err, json.Valid(raw1))
	}

	// Unsafe Replace (duplicate kid or two active keys for same alg) must fail
	// without bumping version or mutating the live set.
	dupActive := mustMakeKey(t, ES256, StateActive)
	if err := set.Replace(k1, dupActive); err == nil {
		t.Fatal("expected error for two active ES256 keys")
	}
	if set.Version() != 1 {
		t.Fatalf("failed Replace bumped version to %d", set.Version())
	}
	if got, err := set.Active(ES256); err != nil || got.KID() != k1.KID() {
		t.Fatalf("Active(ES256) after failed Replace = %v, %v", got, err)
	}

	// Valid Replace publishes next key and bumps Version immediately.
	kNext := mustMakeKey(t, ES256, StateNext)
	if err := set.Replace(k1, k2, kNext); err != nil {
		t.Fatalf("Replace(k1, k2, kNext): %v", err)
	}
	if got := set.Version(); got != 2 {
		t.Fatalf("Version() after Replace = %d, want 2", got)
	}
	if _, ok := set.ByKID(kNext.KID()); !ok {
		t.Fatal("new next key not found via ByKID after Replace")
	}
	raw2, err := set.MarshalJWKS()
	if err != nil || string(raw2) == string(raw1) {
		t.Fatalf("MarshalJWKS did not update after Replace: err=%v", err)
	}

	// Concurrent readers and rotations must be race-free.
	k1Passive, err := WithState(k1, StatePassive)
	if err != nil {
		t.Fatal(err)
	}
	kNextActive, err := WithState(kNext, StateActive)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = set.Version()
					_, _ = set.Active(ES256)
					_, _ = set.ByKID(k1.KID())
					_ = set.Algorithms()
					_, _ = set.MarshalJWKS()
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		if i%2 == 0 {
			if err := set.Replace(k1Passive, k2, kNextActive); err != nil {
				t.Errorf("Replace even: %v", err)
			}
		} else {
			if err := set.Replace(k1, k2, kNext); err != nil {
				t.Errorf("Replace odd: %v", err)
			}
		}
	}
	close(stop)
	wg.Wait()
	if set.Version() < 52 {
		t.Fatalf("expected Version >= 52, got %d", set.Version())
	}
}
