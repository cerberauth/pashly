package cmd

import (
	"testing"
	"time"

	"github.com/cerberauth/pashly/internal/hash"
	"github.com/cerberauth/pashly/internal/target"
	"github.com/stretchr/testify/require"
)

// fuzzResolveBudget is how long a single resolveHash may take; it only
// detects and decodes, so anything slow means a parameter is being acted on.
const fuzzResolveBudget = 2 * time.Second

// FuzzResolveHash feeds arbitrary strings to resolveHash, both with
// auto-detection and with every algorithm and target forced, and asserts
// that nothing panics and that it returns quickly.
func FuzzResolveHash(f *testing.F) {
	cheap := hash.Params{Cost: 4, N: 1 << 4, R: 1, P: 1, Memory: 8, Time: 1, Parallelism: 1, Iterations: 10}
	for _, id := range hash.IDs() {
		algo, err := hash.Get(id)
		require.NoError(f, err)
		if algo.LegacyOnly() {
			continue
		}
		r, err := algo.Hash([]byte("password"), cheap)
		require.NoError(f, err)
		encoded, err := algo.Encode(r)
		require.NoError(f, err)
		f.Add(encoded)
	}
	for _, name := range target.Names() {
		adapter, err := target.Get(name)
		require.NoError(f, err)
		r, err := adapter.Hash([]byte("password"), cheap)
		require.NoError(f, err)
		encoded, err := adapter.Encode(r)
		require.NoError(f, err)
		f.Add(encoded)
	}
	f.Add("$1$saltsalt$//251epTQaKpm7/bnAD.Z.")
	f.Add("$P$616oJgEUyLNuWon9U5H4XwjiWXpPji/")

	overrides := append([]string{""}, hash.IDs()...)
	overrides = append(overrides, target.Names()...)

	f.Fuzz(func(t *testing.T, encoded string) {
		for _, override := range overrides {
			start := time.Now()
			_, _ = resolveHash(encoded, override)
			require.Less(t, time.Since(start), fuzzResolveBudget, "resolveHash(%q) too slow", override)
		}
	})
}
