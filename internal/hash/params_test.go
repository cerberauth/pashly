package hash

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParamsWithDefaults(t *testing.T) {
	defaults := Params{Cost: 12, N: 1 << 17, R: 8, P: 1, Memory: 19456, Time: 2, Parallelism: 1, Iterations: 600000, SaltLength: 16, KeyLength: 32}

	assert.Equal(t, defaults, Params{}.WithDefaults(defaults))

	got := Params{Cost: 5, Iterations: 10, KeyLength: 64}.WithDefaults(defaults)
	assert.Equal(t, 5, got.Cost)
	assert.Equal(t, 10, got.Iterations)
	assert.Equal(t, 64, got.KeyLength)
	assert.Equal(t, 16, got.SaltLength)
	assert.Equal(t, uint32(19456), got.Memory)
}

func TestParamsValidate(t *testing.T) {
	valid := map[string]Params{
		IDBcrypt:       {Cost: 4},
		IDScrypt:       {N: 1 << 15, R: 8, P: 1},
		IDArgon2id:     {Memory: 19456, Time: 2, Parallelism: 1},
		IDArgon2i:      {Memory: 12288, Time: 3, Parallelism: 1},
		IDPbkdf2Sha1:   {Iterations: 1},
		IDPbkdf2Sha256: {Iterations: 600000},
		IDPbkdf2Sha512: {Iterations: MaxPBKDF2Iterations},
		IDPhpass:       {},
	}
	for id, p := range valid {
		t.Run("valid "+id, func(t *testing.T) {
			assert.NoError(t, p.Validate(id))
		})
	}

	invalid := map[string]Params{
		IDBcrypt:       {Cost: 3},
		IDScrypt:       {N: 3, R: 8, P: 1},
		IDArgon2id:     {Memory: 4, Time: 1, Parallelism: 1},
		IDArgon2i:      {Memory: 8, Time: 0, Parallelism: 1},
		IDPbkdf2Sha1:   {Iterations: 0},
		IDPbkdf2Sha256: {Iterations: -1},
		IDPbkdf2Sha512: {Iterations: MaxPBKDF2Iterations + 1},
	}
	for id, p := range invalid {
		t.Run("invalid "+id, func(t *testing.T) {
			assert.Error(t, p.Validate(id))
		})
	}
}

func TestBcryptHashRejectsOutOfRangeCost(t *testing.T) {
	algo, err := Get(IDBcrypt)
	require.NoError(t, err)
	for _, cost := range []int{1, 3, 32} {
		_, err := algo.Hash([]byte("pw"), Params{Cost: cost})
		assert.Error(t, err, "cost %d", cost)
	}
}
