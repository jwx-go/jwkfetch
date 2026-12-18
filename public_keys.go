package jwkfetch

import (
	"fmt"
	"reflect"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

func filterPublicKeys(set jwk.Set) (jwk.Set, error) {
	filtered, err := set.Clone()
	if err != nil {
		return nil, err
	}
	needsRemoval := false
	var nonComparable string
	n := filtered.Len()
	for i := range n {
		key, ok := filtered.Key(i)
		if !ok {
			continue
		}
		if !isSupportedPublicKey(key) {
			needsRemoval = true
		}
		if !reflect.TypeOf(key).Comparable() && nonComparable == "" {
			nonComparable = fmt.Sprintf("%T", key)
		}
	}
	if needsRemoval && nonComparable != "" {
		return nil, fmt.Errorf("cannot filter non-comparable JWK key type %s", nonComparable)
	}
	for i := filtered.Len() - 1; i >= 0; i-- {
		key, ok := filtered.Key(i)
		if ok && !isSupportedPublicKey(key) {
			if err := filtered.RemoveKey(key); err != nil {
				return nil, err
			}
		}
	}
	return filtered, nil
}

func isSupportedPublicKey(key jwk.Key) bool {
	// Unsupported placeholders retain the original JWK JSON, which may include
	// private members such as d, p, q, dp, dq, qi, oth, k, or AKP priv. Drop
	// placeholders without inspecting or logging their raw values.
	if jwk.IsUnsupportedKey(key) || key.KeyType() == jwa.OctetSeq() {
		return false
	}
	// Some public key implementations retain unrecognized members as fields.
	// Check the registered private member names even when IsPrivate is false,
	// such as an RSA public key that also carries p or q but omits d.
	for _, name := range []string{
		jwk.RSADKey, jwk.RSAPKey, jwk.RSAQKey, jwk.RSADPKey, jwk.RSADQKey,
		jwk.RSAQIKey, "oth", jwk.ECDSADKey, jwk.OKPDKey,
		jwk.SymmetricOctetsKey, jwk.AKPPrivKey,
	} {
		if _, ok := key.Field(name); ok {
			return false
		}
	}
	asymmetric, ok := key.(jwk.AsymmetricKey)
	return ok && !asymmetric.IsPrivate()
}
