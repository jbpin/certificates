package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/smallstep/certificates/errs"
)

func Test_writeResponse(t *testing.T) {
	type args struct {
		w           http.ResponseWriter
		r           *http.Request
		data        []byte
		contentType string
		status      int
	}
	tests := []struct {
		name        string
		args        args
		wantBody    string
		wantHeaders map[string]string
	}{
		{
			name: "ok",
			args: args{
				w:           httptest.NewRecorder(),
				r:           httptest.NewRequest("GET", "/", nil),
				data:        []byte("hello world"),
				contentType: "application/pkcs7-mime; smime-type=certs-only",
				status:      http.StatusOK,
			},
			wantBody: base64.StdEncoding.EncodeToString([]byte("hello world")),
			wantHeaders: map[string]string{
				"Content-Type":              "application/pkcs7-mime; smime-type=certs-only",
				"Content-Transfer-Encoding": "base64",
			},
		},
		{
			name: "ok/csrattrs",
			args: args{
				w:           httptest.NewRecorder(),
				r:           httptest.NewRequest("GET", "/", nil),
				data:        []byte("attribute data"),
				contentType: "application/csrattrs",
				status:      http.StatusOK,
			},
			wantBody: base64.StdEncoding.EncodeToString([]byte("attribute data")),
			wantHeaders: map[string]string{
				"Content-Type":              "application/csrattrs",
				"Content-Transfer-Encoding": "base64",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writeResponse(tt.args.w, tt.args.data, tt.args.contentType, tt.args.status)
			resp := tt.args.w.(*httptest.ResponseRecorder)

			assert.Equal(t, tt.args.status, resp.Code)
			assert.Equal(t, tt.wantBody, resp.Body.String())

			for k, v := range tt.wantHeaders {
				assert.Equal(t, v, resp.Header().Get(k))
			}
		})
	}
}

func Test_parseForwardedClientCertificates(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mustCert := func(serial int64) []byte {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		require.NoError(t, err)
		return der
	}
	leaf, intermediate := base64.StdEncoding.EncodeToString(mustCert(1)), base64.StdEncoding.EncodeToString(mustCert(2))

	tests := []struct {
		name       string
		value      string
		wantSerial []int64
		wantErr    bool
	}{
		{name: "single certificate", value: leaf, wantSerial: []int64{1}},
		{name: "traefik comma separated chain keeps the leaf first", value: leaf + "," + intermediate, wantSerial: []int64{1, 2}},
		{name: "url escaped chain", value: url.QueryEscape(leaf + "," + intermediate), wantSerial: []int64{1, 2}},
		{name: "invalid base64", value: "not base64!", wantErr: true},
		{name: "invalid escape", value: "%zz", wantErr: true},
		{name: "not a certificate", value: base64.StdEncoding.EncodeToString([]byte("nope")), wantErr: true},
		{name: "empty", value: ",", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certs, err := parseForwardedClientCertificates(tt.value)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Len(t, certs, len(tt.wantSerial))
			for i, serial := range tt.wantSerial {
				require.Equal(t, serial, certs[i].SerialNumber.Int64())
			}
		})
	}
}

func Test_failSign(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantCode int
		wantBody string
	}{
		{"webhook refusal is a generic 403", fmt.Errorf("error generating certificate: %w", errs.ForbiddenErr(errors.New("no enrolled profile (DENIED)"), "no enrolled profile (DENIED)")), http.StatusForbidden, "certificate request denied\n"},
		{"other errors stay 500", errors.New("kms unavailable"), http.StatusInternalServerError, "failed issuing certificate: kms unavailable\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			failSign(w, httptest.NewRequest(http.MethodPost, "/simpleenroll", http.NoBody), tt.err)
			assert.Equal(t, tt.wantCode, w.Code)
			assert.Equal(t, tt.wantBody, w.Body.String())
		})
	}
}

type kmsBusy struct{}

func (kmsBusy) Error() string              { return "KMS busy" }
func (kmsBusy) RetryAfter() time.Duration { return 5 * time.Second }

// idruide: the idruidekms BusyError, under the authority's 500 wrapper, is a 503 with Retry-After.
func Test_failSign_kmsBusy(t *testing.T) {
	w := httptest.NewRecorder()
	err := errs.Wrap(http.StatusInternalServerError, fmt.Errorf("error creating certificate: %w", kmsBusy{}), "authority.Sign")
	failSign(w, httptest.NewRequest(http.MethodPost, "/simpleenroll", http.NoBody), err)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Equal(t, "5", w.Header().Get("Retry-After"))
	assert.Equal(t, "certificate authority busy, retry later\n", w.Body.String())
}
