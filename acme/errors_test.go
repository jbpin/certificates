package acme

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustJSON(t *testing.T, m map[string]any) string {
	t.Helper()

	b, err := json.Marshal(m)
	require.NoError(t, err)

	return string(b)
}

func TestError_WithAdditionalErrorDetail(t *testing.T) {
	internalJSON := mustJSON(t, map[string]any{
		"detail": "The server experienced an internal error",
		"type":   "urn:ietf:params:acme:error:serverInternal",
	})
	malformedErr := NewError(ErrorMalformedType, "malformed error") // will result in Err == nil behavior
	malformedJSON := mustJSON(t, map[string]any{
		"detail": "The request message was malformed",
		"type":   "urn:ietf:params:acme:error:malformed",
	})
	withDetailJSON := mustJSON(t, map[string]any{
		"detail": "Attestation statement cannot be verified: invalid property",
		"type":   "urn:ietf:params:acme:error:badAttestationStatement",
	})
	tests := []struct {
		name string
		err  *Error
		want string
	}{
		{"internal", NewDetailedError(ErrorServerInternalType, ""), internalJSON},
		{"nil err", malformedErr, malformedJSON},
		{"detailed", NewDetailedError(ErrorBadAttestationStatementType, "invalid property"), withDetailJSON},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := json.Marshal(tt.err)
			require.NoError(t, err)

			// tests if the additional error detail is included in the JSON representation
			// of the ACME error. This is what is returned to ACME clients and being logged
			// by the CA.
			assert.JSONEq(t, tt.want, string(b))
		})
	}
}

// idruide: a 429 (KMS call queue) carries Retry-After.
func TestError_Render_retryAfter(t *testing.T) {
	e := NewError(ErrorRateLimitedType, "busy")
	e.Status = http.StatusTooManyRequests
	w := httptest.NewRecorder()
	e.Render(w, httptest.NewRequest(http.MethodPost, "/finalize", http.NoBody))
	assert.Equal(t, http.StatusTooManyRequests, w.Code)
	assert.Equal(t, "5", w.Header().Get("Retry-After"))

	w = httptest.NewRecorder()
	NewError(ErrorMalformedType, "bad").Render(w, httptest.NewRequest(http.MethodPost, "/finalize", http.NoBody))
	assert.Empty(t, w.Header().Get("Retry-After"))
}
