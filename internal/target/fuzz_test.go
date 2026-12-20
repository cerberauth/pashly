package target

import (
	"testing"
	"time"

	"github.com/cerberauth/pashly/internal/hash"
	"github.com/stretchr/testify/require"
)

// fuzzDecodeBudget is how long a single Decode may take. Decode only parses
// and validates, so anything slow means a parameter is being acted on.
const fuzzDecodeBudget = 2 * time.Second

// FuzzDecode feeds arbitrary strings to every target adapter's Decode. It
// asserts that nothing panics, that Decode is fast, and that a decoded
// hash survives an Encode -> Decode round-trip.
func FuzzDecode(f *testing.F) {
	cheap := hash.Params{Cost: 4, Iterations: 10}
	for _, name := range Names() {
		adapter, err := Get(name)
		require.NoError(f, err)
		r, err := adapter.Hash([]byte("password"), cheap)
		require.NoError(f, err)
		encoded, err := adapter.Encode(r)
		require.NoError(f, err)
		f.Add(encoded)
	}
	f.Add(wordpress68Hash)

	f.Fuzz(func(t *testing.T, encoded string) {
		for _, name := range Names() {
			adapter, err := Get(name)
			require.NoError(t, err)

			start := time.Now()
			r, err := adapter.Decode(encoded)
			require.Less(t, time.Since(start), fuzzDecodeBudget, "%s Decode too slow", name)
			if err != nil {
				continue
			}

			reencoded, err := adapter.Encode(r)
			if err != nil {
				continue
			}
			again, err := adapter.Decode(reencoded)
			require.NoError(t, err, "%s: re-decoding %q", name, reencoded)
			require.Equal(t, r.Params, again.Params, "%s round-trip params", name)
			require.Equal(t, r.Salt, again.Salt, "%s round-trip salt", name)
			require.Equal(t, normalizeKey(r), normalizeKey(again), "%s round-trip key", name)
		}
	})
}

// normalizeKey drops the bcrypt minor version ($2a$/$2b$/$2y$), which the
// WordPress adapter deliberately rewrites to $2y$ on encode.
func normalizeKey(r hash.Result) []byte {
	if r.Algorithm == hash.IDBcrypt && len(r.Key) >= 4 {
		return r.Key[4:]
	}
	return r.Key
}
