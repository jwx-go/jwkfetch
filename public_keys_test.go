package jwkfetch_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jwx-go/jwkfetch/v4"
	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/require"
)

func mixedKeySet(t *testing.T) jwk.Set {
	t.Helper()
	private := generateRsaJwk(t)
	public, err := private.PublicKey()
	require.NoError(t, err)
	privateJSON, err := jsonv2.Marshal(private)
	require.NoError(t, err)
	var partialRSAFields map[string]any
	require.NoError(t, jsonv2.Unmarshal(privateJSON, &partialRSAFields))
	delete(partialRSAFields, jwk.RSADKey)
	partialRSAJSON, err := jsonv2.Marshal(partialRSAFields)
	require.NoError(t, err)
	partialRSA, err := jwk.ParseKey(partialRSAJSON)
	require.NoError(t, err)
	partialAsymmetric, ok := partialRSA.(jwk.AsymmetricKey)
	require.True(t, ok)
	require.False(t, partialAsymmetric.IsPrivate())
	if _, ok := partialRSA.Field(jwk.RSAPKey); !ok {
		t.Fatal("partial RSA key must retain p as an extension field")
	}
	symmetric, err := jwk.Import[jwk.Key]([]byte("test symmetric key"))
	require.NoError(t, err)
	unsupportedSet, err := jwk.Parse([]byte(`{"keys":[{"kty":"unknown","d":"secret","priv":"secret","k":"secret"}]}`))
	require.NoError(t, err)
	unsupported, ok := unsupportedSet.Key(0)
	require.True(t, ok)
	require.True(t, jwk.IsUnsupportedKey(unsupported))

	set := jwk.NewSet()
	for _, key := range []jwk.Key{private, public, partialRSA, symmetric, unsupported} {
		require.NoError(t, set.AddKey(key))
	}
	require.NoError(t, set.Set("issuer", "test issuer"))
	return set
}

func privateOnlySet(t *testing.T) jwk.Set {
	t.Helper()
	private := generateRsaJwk(t)
	symmetric, err := jwk.Import[jwk.Key]([]byte("test symmetric key"))
	require.NoError(t, err)
	unsupportedSet, err := jwk.Parse([]byte(`{"keys":[{"kty":"unknown","d":"secret","priv":"secret","k":"secret"}]}`))
	require.NoError(t, err)
	unsupported, ok := unsupportedSet.Key(0)
	require.True(t, ok)
	set := jwk.NewSet()
	for _, key := range []jwk.Key{private, symmetric, unsupported} {
		require.NoError(t, set.AddKey(key))
	}
	return set
}

func requireContainsPrivateAndSymmetric(t *testing.T, set jwk.Set) {
	t.Helper()
	privateFound := false
	symmetricFound := false
	for i := range set.Len() {
		key, ok := set.Key(i)
		require.True(t, ok)
		if key.KeyType() == jwa.OctetSeq() {
			symmetricFound = true
		}
		if asymmetric, ok := key.(jwk.AsymmetricKey); ok && asymmetric.IsPrivate() {
			privateFound = true
		}
	}
	require.True(t, privateFound, "private asymmetric retrieval remains available by default")
	require.True(t, symmetricFound, "symmetric retrieval remains available by default")
}

func TestClientPublicKeysOnlyIsOptIn(t *testing.T) {
	raw, err := jsonv2.Marshal(mixedKeySet(t))
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	defaultClient := jwkfetch.NewClient(jwkfetch.WithHTTPClient(srv.Client()))
	all, err := defaultClient.Fetch(context.Background(), srv.URL)
	require.NoError(t, err)
	require.Equal(t, 5, all.Len(), "private, symmetric, and unsupported keys remain available by default")
	requireContainsPrivateAndSymmetric(t, all)

	publicClient := jwkfetch.NewClient(
		jwkfetch.WithHTTPClient(srv.Client()),
		jwkfetch.WithPublicKeysOnly(true),
	)
	publicSet, err := publicClient.Fetch(context.Background(), srv.URL)
	require.NoError(t, err)
	require.Equal(t, 1, publicSet.Len())
	issuer, ok := publicSet.Field("issuer")
	require.True(t, ok)
	require.Equal(t, "test issuer", issuer)
	key, ok := publicSet.Key(0)
	require.True(t, ok)
	asymmetric, ok := key.(jwk.AsymmetricKey)
	require.True(t, ok)
	require.False(t, asymmetric.IsPrivate())
	require.NotEqual(t, jwa.OctetSeq(), key.KeyType())
}

func TestCachePublicKeysOnlyFilteredEmptyRefreshReplacesStaleKeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mixed, err := jsonv2.Marshal(mixedKeySet(t))
	require.NoError(t, err)
	privateOnly, err := jsonv2.Marshal(privateOnlySet(t))
	require.NoError(t, err)
	var empty atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if empty.Load() {
			_, _ = w.Write(privateOnly)
			return
		}
		_, _ = w.Write(mixed)
	}))
	defer srv.Close()

	c, err := jwkfetch.NewCache(ctx, httprc.NewClient(), jwkfetch.WithPublicKeysOnly(true))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Shutdown(context.Background())) })
	require.NoError(t, c.Register(ctx, srv.URL, jwkfetch.WithConstantInterval(time.Hour)))
	first, err := c.Lookup(ctx, srv.URL)
	require.NoError(t, err)
	require.Equal(t, 1, first.Len())

	empty.Store(true)
	refreshed, err := c.Refresh(ctx, srv.URL)
	require.NoError(t, err)
	require.NotNil(t, refreshed)
	require.Equal(t, 0, refreshed.Len(), "successful empty public-key refresh replaces the stale key")
}

func TestCachePrivateAndSymmetricRetrievalRemainsAvailableByDefault(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, err := jsonv2.Marshal(mixedKeySet(t))
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	c, err := jwkfetch.NewCache(ctx, httprc.NewClient())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Shutdown(context.Background())) })
	require.NoError(t, c.Register(ctx, srv.URL, jwkfetch.WithConstantInterval(time.Hour)))
	set, err := c.Lookup(ctx, srv.URL)
	require.NoError(t, err)
	require.Equal(t, 5, set.Len())
	requireContainsPrivateAndSymmetric(t, set)
}
