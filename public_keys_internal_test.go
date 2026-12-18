package jwkfetch

import (
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"
)

type nonComparableJWK struct {
	jwk.Key

	privateField []byte
}

func (nonComparableJWK) KeyType() jwa.KeyType { return jwa.RSA() }

func (k nonComparableJWK) Field(name string) (any, bool) {
	if name == jwk.RSAPKey {
		return k.privateField, true
	}
	return nil, false
}

func (nonComparableJWK) IsPrivate() bool { return false }

func TestFilterPublicKeysReturnsErrorForNonComparablePrivateKey(t *testing.T) {
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(nonComparableJWK{privateField: []byte("secret")}))
	_, err := filterPublicKeys(set)
	require.ErrorContains(t, err, "non-comparable JWK key type")
}
