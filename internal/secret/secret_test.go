// Tests the sealed tokens: a value comes back from its own token, and a token that was changed, cut short or sealed
// under another key is refused.

package secret

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// grant is a small value sealed into a token.
type grant struct {
	ID   string `json:"id"`
	Uses int    `json:"uses"`
}

// testSealer returns a local sealer whose key is the given byte repeated.
func testSealer(t *testing.T, fill byte) *LocalSealer {
	t.Helper()
	sealer, err := NewLocalSealer(base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(fill), 32))))
	require.NoError(t, err)
	return sealer
}

// TestSealedToken checks a token opens to the value it was made from, differs each time, and is refused when altered, malformed or opened with another key.
func TestSealedToken(t *testing.T) {
	sealer := testSealer(t, 'a')
	in := grant{ID: "doc-1", Uses: 3}
	token, err := SealToken(sealer, in)
	require.NoError(t, err)
	require.NotContains(t, token, "doc-1")
	var out grant
	require.NoError(t, OpenToken(sealer, token, &out))
	require.Equal(t, in, out)
	again, err := SealToken(sealer, in)
	require.NoError(t, err)
	require.NotEqual(t, token, again)

	for name, bad := range map[string]string{
		"empty":     "",
		"one part":  "abc",
		"not text":  "!!!.???",
		"changed":   token[:len(token)-2] + "AA",
		"cut short": token[:len(token)/2],
	} {
		require.ErrorIs(t, OpenToken(sealer, bad, &out), ErrBadToken, name)
	}
	require.ErrorIs(t, OpenToken(testSealer(t, 'b'), token, &out), ErrBadToken)
}
