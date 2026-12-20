/*
Copyright © 2025 Zeno Belli xeno@os76.xyz
*/

package errdisp

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/xenos76/https-wrench/internal/certinfo"
	"github.com/xenos76/https-wrench/internal/jwks"
	"github.com/xenos76/https-wrench/internal/jwtinfo"
	"github.com/xenos76/https-wrench/internal/requests"
)

// TestCause checks Cause unwraps to the deepest single-cause leaf.
func TestCause(t *testing.T) {
	t.Parallel()

	require.NoError(t, Cause(nil))

	leaf := errors.New("leaf")
	require.Equal(t, leaf, Cause(leaf))

	wrapped := fmt.Errorf("mid: %w", fmt.Errorf("inner: %w", leaf))
	require.Equal(t, leaf, Cause(wrapped))
}

// TestFormatCause checks FormatCause prefers domain leaves over wrap text.
func TestFormatCause(t *testing.T) {
	t.Parallel()

	require.Empty(t, FormatCause(nil))

	t.Run("os cause under read wrap", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("failed to read CA bundle file: %w", errors.New("open x: no such file or directory"))
		require.Equal(t, "open x: no such file or directory", FormatCause(err))
	})

	t.Run("PEM sentinel", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("error reading private key file: %w", certinfo.ErrPEMDecode)
		require.Equal(t, certinfo.ErrPEMDecode.Error(), FormatCause(err))
	})

	t.Run("typed no certs", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("wrap: %w", &certinfo.NoCertsInFileError{Path: "a.pem"})
		require.Equal(t, "no valid certificates found in file a.pem", FormatCause(err))
	})

	t.Run("typed empty arg", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("wrap: %w", &certinfo.EmptyArgError{Name: "caBundlePath"})
		require.Equal(t, "empty string provided as caBundlePath", FormatCause(err))
	})

	t.Run("jwtinfo empty arg", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("wrap: %w", &jwtinfo.EmptyArgError{Name: "request URL"})
		require.Equal(t, "empty string provided as request URL", FormatCause(err))
	})

	t.Run("jwtinfo token status", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("request: %w", &jwtinfo.TokenStatusError{Code: 401})
		require.Equal(t, "token request returned the following status code: 401", FormatCause(err))
	})

	t.Run("jwtinfo claim missing", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("claims: %w", &jwtinfo.ClaimError{Claim: "exp", Kind: jwtinfo.ClaimMissing})
		require.Equal(t, "exp claim missing", FormatCause(err))
	})

	t.Run("jwks PEM sentinel", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("generate: %w", jwks.ErrPEMDecode)
		require.Equal(t, jwks.ErrPEMDecode.Error(), FormatCause(err))
	})

	t.Run("requests empty arg", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("SetServerName error: %w", &requests.EmptyArgError{Name: "serverName"})
		require.Equal(t, "empty string provided as serverName", FormatCause(err))
	})

	t.Run("certinfo invalid TLS endpoint", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("set: %w", &certinfo.InvalidTLSEndpointError{Endpoint: "bad"})
		require.Equal(t, `invalid TLS endpoint "bad"`, FormatCause(err))
	})
}

// TestFormatCause_TypedErrors checks FormatCause unwrapping across jwtinfo and requests error structs.
func TestFormatCause_TypedErrors(t *testing.T) {
	t.Parallel()

	t.Run("jwtinfo typed errors", func(t *testing.T) {
		t.Parallel()

		errs := []error{
			&jwtinfo.InvalidJWTFormatError{Name: "testToken"},
			&jwtinfo.InvalidJSONPartError{Name: "testToken", Part: "header"},
			&jwtinfo.InvalidKVError{Value: "invalid-kv"},
			&jwtinfo.EmptyParamNameError{KV: "=val"},
			&jwtinfo.InvalidRenewThresholdError{Value: 150.0},
			&jwtinfo.InvalidBase64PartError{Name: "testToken", Part: "header"},
			&jwtinfo.JWTParseError{Source: "file"},
		}

		for _, e := range errs {
			wrapped := fmt.Errorf("wrap: %w", e)
			require.Equal(t, e.Error(), FormatCause(wrapped))
		}
	})

	t.Run("requests typed errors", func(t *testing.T) {
		t.Parallel()

		errs := []error{
			&requests.ServerNameURLError{Value: "https://invalid"},
			&requests.WrongTransportError{Got: 42},
			&requests.InvalidTimeoutError{Value: -5},
			&requests.InvalidURIError{URI: ":bad", Host: "example.com"},
			&requests.InvalidTransportURLError{URL: "::bad"},
			&requests.DuplicateRequestNameError{Name: "dup"},
		}

		for _, e := range errs {
			wrapped := fmt.Errorf("wrap: %w", e)
			require.Equal(t, e.Error(), FormatCause(wrapped))
		}
	})
}

// TestFormat checks Format surfaces domain leaves or top label plus cause.
func TestFormat(t *testing.T) {
	t.Parallel()

	require.Empty(t, Format(nil))

	t.Run("leaf only for sentinel", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("unable to create CA Certs Pool from YAML: %w", certinfo.ErrNoCertsInConfig)
		require.Equal(t, certinfo.ErrNoCertsInConfig.Error(), Format(err))
	})

	t.Run("top context and cause skips middle", func(t *testing.T) {
		t.Parallel()

		leaf := errors.New("open x: no such file or directory")
		err := fmt.Errorf(
			"unable to get endpoint certificates: %w",
			fmt.Errorf("TLS handshake failed: %w", leaf),
		)
		require.Equal(t, "unable to get endpoint certificates: open x: no such file or directory", Format(err))
	})

	t.Run("bare leaf", func(t *testing.T) {
		t.Parallel()

		require.Equal(t, "boom", Format(errors.New("boom")))
	})

	t.Run("jwtinfo sentinel leaf only", func(t *testing.T) {
		t.Parallel()

		err := fmt.Errorf("failed to request refreshed token: %w", jwtinfo.ErrEmptyRequestValues)
		require.Equal(t, jwtinfo.ErrEmptyRequestValues.Error(), Format(err))
	})

	t.Run("certinfo PrivateKeyParseError preserves hint over sentinel and cause", func(t *testing.T) {
		t.Parallel()

		err := &certinfo.PrivateKeyParseError{
			Sentinel: certinfo.ErrUnsupportedKey,
			Msg:      "x509: ML-DSA private keys with both seed and expanded key are not supported",
			Err:      errors.New("inner"),
		}
		require.ErrorIs(t, err, certinfo.ErrUnsupportedKey)
		require.Equal(t, err.Msg, FormatCause(err))
		require.Equal(t, err.Msg, Format(err))
	})
}
