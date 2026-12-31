// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cose "github.com/veraison/go-cose"
)

func TestSignerFromJWK(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name string
		key  crypto.Signer
		alg  cose.Algorithm
		err  string
	}{
		{"P-256", p256, cose.AlgorithmES256, ""},
		{"P-384", p384, cose.AlgorithmES384, ""},
		{"P-521", p521, 0, "unknown elliptic curve"},
		{"Ed25519", ed, 0, "unknown private key type"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := jwk.Import[jwk.Key](tt.key)
			require.NoError(t, err)
			rawJWK, err := json.Marshal(key)
			require.NoError(t, err)

			signer, err := SignerFromJWK(rawJWK)
			if tt.err != "" {
				assert.ErrorContains(t, err, tt.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.alg, signer.Algorithm())
		})
	}
}
