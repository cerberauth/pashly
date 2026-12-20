package hash

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fuzzDecodeBudget is how long a single Decode may take. Decode only parses
// and validates, so anything slow means a parameter is being acted on.
const fuzzDecodeBudget = 2 * time.Second

// cheapParams are low-cost parameters used to seed the corpus.
var cheapParams = Params{Cost: 4, N: 1 << 4, R: 1, P: 1, Memory: 8, Time: 1, Parallelism: 1, Iterations: 10}

var legacySeeds = []string{
	"$1$saltsalt$//251epTQaKpm7/bnAD.Z.",
	"$P$616oJgEUyLNuWon9U5H4XwjiWXpPji/",
	"$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
	"$5$rounds=10000$saltstringsaltstring$3xv.VbSHBb41AL9AvLeujZkZRBAwqFMz2.opqey6IcA",
	"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
}

// fuzzSeeds returns a valid encoded hash for every algorithm that can
// produce one, plus known legacy vectors.
func fuzzSeeds(tb testing.TB) []string {
	tb.Helper()
	seeds := append([]string{}, legacySeeds...)
	for _, id := range IDs() {
		algo, err := Get(id)
		require.NoError(tb, err)
		if algo.LegacyOnly() {
			continue
		}
		r, err := algo.Hash([]byte("password"), cheapParams)
		require.NoError(tb, err)
		encoded, err := algo.Encode(r)
		require.NoError(tb, err)
		seeds = append(seeds, encoded)
	}
	return seeds
}

// affordable reports whether verifying a hash with the decoded params stays
// cheap enough for a fuzz run. The decode limits are sized for real hashes,
// and a fuzzer will happily find a valid one that takes minutes to verify.
func affordable(r Result) bool {
	p := r.Params
	switch {
	case p.Cost > 6:
		return false
	case p.Iterations > 20_000:
		return false
	case p.N > 1<<12 || p.R > 16 || p.P > 16:
		return false
	case p.Memory > 1<<12 || p.Time > 4 || p.Parallelism > 4:
		return false
	}
	return true
}

// FuzzDecode feeds arbitrary strings to every algorithm's Detect and Decode.
// It asserts that nothing panics, that Decode is fast, and that a decoded
// hash survives an Encode -> Decode round-trip.
func FuzzDecode(f *testing.F) {
	for _, s := range fuzzSeeds(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, encoded string) {
		for _, id := range IDs() {
			algo, err := Get(id)
			require.NoError(t, err)
			_ = algo.Detect(encoded)

			start := time.Now()
			r, err := algo.Decode(encoded)
			require.Less(t, time.Since(start), fuzzDecodeBudget, "%s Decode too slow", id)
			if err != nil {
				continue
			}

			reencoded, err := algo.Encode(r)
			if err != nil {
				continue // legacy algorithms are decode-only
			}
			again, err := algo.Decode(reencoded)
			require.NoError(t, err, "%s: re-decoding %q", id, reencoded)
			require.Equal(t, r.Params, again.Params, "%s round-trip params", id)
			require.Equal(t, r.Salt, again.Salt, "%s round-trip salt", id)
			require.Equal(t, r.Key, again.Key, "%s round-trip key", id)
		}
	})
}

// FuzzVerify feeds arbitrary hashes and passwords to every algorithm's
// Verify. Hashes whose parameters would make verification slow are skipped
// (see affordable), since their cost is legitimate, not a bug.
func FuzzVerify(f *testing.F) {
	for _, s := range fuzzSeeds(f) {
		f.Add(s, "password")
		f.Add(s, "")
	}
	f.Fuzz(func(t *testing.T, encoded, password string) {
		for _, id := range IDs() {
			algo, err := Get(id)
			require.NoError(t, err)

			r, err := algo.Decode(encoded)
			if err != nil {
				_, err = algo.Verify([]byte(password), encoded)
				require.Error(t, err, "%s: Verify accepted a hash Decode rejects", id)
				continue
			}
			if !affordable(r) {
				continue
			}
			_, _ = algo.Verify([]byte(password), encoded)
		}
	})
}
