package target

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/cerberauth/pashly/internal/hash"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// knownAnswer is a hash produced by (or documented for) a real platform,
// with the password it was made from and the upstream version it came from.
// Unlike the round-trip tests, these catch format mismatches with the
// platform itself.
type knownAnswer struct {
	Target   string `json:"target"`
	Upstream string `json:"upstream"`
	Password string `json:"password"`
	Hash     string `json:"hash"`

	// Reencode marks formats whose encoding is deterministic given the
	// decoded result, so Encode must reproduce Hash exactly.
	Reencode bool `json:"reencode"`
}

func TestKnownAnswers(t *testing.T) {
	raw, err := os.ReadFile("testdata/known_answers.json")
	require.NoError(t, err)
	var fixtures []knownAnswer
	require.NoError(t, json.Unmarshal(raw, &fixtures))

	covered := map[string]bool{}
	for _, fx := range fixtures {
		covered[fx.Target] = true
		t.Run(fx.Target+"/"+fx.Upstream, func(t *testing.T) {
			require.NotEmpty(t, fx.Upstream, "fixtures must record the upstream version")

			adapter, err := Get(fx.Target)
			require.NoError(t, err)
			r, err := adapter.Decode(fx.Hash)
			require.NoError(t, err)

			algo, err := hash.Get(adapter.AlgorithmID())
			require.NoError(t, err)
			canonical, err := algo.Encode(r)
			require.NoError(t, err)

			ok, err := algo.Verify(adapter.PreparePassword([]byte(fx.Password)), canonical)
			require.NoError(t, err)
			assert.True(t, ok, "correct password must verify")

			ok, err = algo.Verify(adapter.PreparePassword([]byte(fx.Password+"x")), canonical)
			require.NoError(t, err)
			assert.False(t, ok, "wrong password must not verify")

			if fx.Reencode {
				encoded, err := adapter.Encode(r)
				require.NoError(t, err)
				assert.Equal(t, fx.Hash, encoded)
			}
		})
	}

	for _, name := range Names() {
		assert.True(t, covered[name], "no known-answer fixture for target %s", name)
	}
}
