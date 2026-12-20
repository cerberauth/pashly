package hash

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestB64DecodeRejectsLineBreaks(t *testing.T) {
	for _, s := range []string{"\r", "\n", "AAAA\n", "AA\rAA"} {
		_, err := b64Decode(s)
		assert.Error(t, err, "%q", s)
	}
	got, err := b64Decode("AAAA")
	require.NoError(t, err)
	assert.Len(t, got, 3)
}

// A key made only of a line break used to decode to an empty key, which
// then failed to re-decode after Encode (found by FuzzDecode).
func TestPBKDF2DecodeRejectsLineBreakKey(t *testing.T) {
	algo, err := Get(IDPbkdf2Sha1)
	require.NoError(t, err)
	_, err = algo.Decode("$pbkdf2-sha1$i=1$00$\r")
	assert.Error(t, err)
}

func TestBcryptDecodeRejectsMalformed(t *testing.T) {
	algo, err := Get(IDBcrypt)
	require.NoError(t, err)
	for _, s := range []string{
		"",
		"$0000700000000000000000000000000000000000000000000000000000",
		"$2a$10$tooshort",
		"$2a$10$" + "0000000000000000000000000000000000000000000000000000!",
	} {
		_, err := algo.Decode(s)
		assert.Error(t, err, "%q", s)
	}
}

func TestBcryptVerifyRejectsMalformed(t *testing.T) {
	algo, err := Get(IDBcrypt)
	require.NoError(t, err)
	_, err = algo.Verify([]byte("pw"), "$0000700000000000000000000000000000000000000000000000000000")
	assert.Error(t, err)
}
