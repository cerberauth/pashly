package hash

import (
	"encoding/base64"
	"errors"
	"strings"
)

// phcEncoding is the unpadded standard base64 alphabet used by the PHC
// string format for salts and derived keys.
var phcEncoding = base64.RawStdEncoding

func b64Encode(b []byte) string { return phcEncoding.EncodeToString(b) }

// b64Decode decodes a PHC base64 field. encoding/base64 silently skips \r
// and \n, which would let a field made only of line breaks decode to an
// empty salt or key, so they are rejected explicitly.
func b64Decode(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("illegal line break in base64 data")
	}
	return phcEncoding.DecodeString(s)
}
