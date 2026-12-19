package hashedapikey

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	headerName = "X-API-Key"
	keyOne     = "7xK9mP2qR8vN4wY6aB3cD5eF1gH0jL2z"
	keyTwo     = "0123456789abcdefghijklmnopqrstuv"

	// defaultBasicChallenge is the default Basic challenge with the Doors of
	// Durin realm.
	defaultBasicChallenge = `Basic realm="The Doors of Durin, Lord of Moria. Speak, friend, and enter."`
)

func digest(key string) string {
	return hashPrefix + hashHex(key)
}

func hashHex(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func boolPtr(v bool) *bool {
	return &v
}

func newMiddleware(t *testing.T, cfg *Config, next http.Handler) *hashedAPIKey {
	t.Helper()
	if next == nil {
		next = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
	}
	h, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	mw, ok := h.(*hashedAPIKey)
	if !ok {
		t.Fatalf("New() returned %T, want *hashedAPIKey", h)
	}
	return mw
}

func doRequest(mw http.Handler, name string, values ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/resource", nil)
	for _, value := range values {
		req.Header.Add(name, value)
	}
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	return rec
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })
	return &buf
}

func TestValidKey(t *testing.T) {
	called := false
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := doRequest(mw, headerName, keyOne)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if !called {
		t.Fatal("next handler was not called")
	}
}

func TestHeaderIsForwarded(t *testing.T) {
	var got string
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get(headerName)
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := doRequest(mw, headerName, keyOne)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if got != keyOne {
		t.Fatalf("forwarded header = %q, want %q", got, keyOne)
	}
}

func TestInvalidKey(t *testing.T) {
	called := false
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))

	rec := doRequest(mw, headerName, keyTwo)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if called {
		t.Fatal("next handler was called for an invalid key")
	}
}

func TestMissingAndEmptyHeader(t *testing.T) {
	tests := []struct {
		name   string
		values []string
	}{
		{name: "missing", values: nil},
		{name: "empty", values: []string{""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				called = true
			}))

			rec := doRequest(mw, headerName, tt.values...)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if called {
				t.Fatal("next handler was called without a valid key")
			}
		})
	}
}

func TestMultipleConfiguredKeys(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne), digest(keyTwo)}}, nil)

	for _, tt := range []struct {
		name string
		key  string
	}{
		{name: "first", key: keyOne},
		{name: "second", key: keyTwo},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := doRequest(mw, headerName, tt.key)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
			}
		})
	}
}

func TestUnknownKey(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}}, nil)

	rec := doRequest(mw, headerName, keyTwo)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestMultipleHeaderValuesRejected(t *testing.T) {
	for _, tt := range []struct {
		name   string
		values []string
	}{
		{name: "valid and invalid", values: []string{keyOne, keyTwo}},
		{name: "valid twice", values: []string{keyOne, keyOne}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, Debug: true}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				called = true
			}))
			buf := captureLog(t)

			rec := doRequest(mw, headerName, tt.values...)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if called {
				t.Fatal("next handler was called for multiple header values")
			}
			if buf.Len() != 0 {
				t.Fatalf("debug log = %q, want empty", buf.String())
			}
		})
	}
}

func TestTooLargeHeader(t *testing.T) {
	called := false
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, Debug: true}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	buf := captureLog(t)

	rec := doRequest(mw, headerName, strings.Repeat("a", maxKeyLength+1))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if called {
		t.Fatal("next handler was called for an oversized header")
	}
	if buf.Len() != 0 {
		t.Fatalf("debug log = %q, want empty", buf.String())
	}
}

func TestMaxKeyLengthBoundary(t *testing.T) {
	key := strings.Repeat("a", maxKeyLength)
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, Debug: true}, nil)
	buf := captureLog(t)

	rec := doRequest(mw, headerName, key)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if want := "SHA256: " + hashHex(key); !strings.Contains(buf.String(), want) {
		t.Fatalf("debug log = %q, want it to contain %q", buf.String(), want)
	}
}

func TestDebugLogsUnknownKeyHash(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, Debug: true}, nil)
	buf := captureLog(t)

	rec := doRequest(mw, headerName, keyTwo)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	logs := buf.String()
	want := "WARN Unknown API key SHA256: " + hashHex(keyTwo)
	if !strings.Contains(logs, want) {
		t.Fatalf("debug log = %q, want it to contain %q", logs, want)
	}
	if strings.Contains(logs, keyTwo) {
		t.Fatalf("debug log leaks the plaintext key: %q", logs)
	}
}

func TestDebugDisabledDoesNotLog(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, Debug: false}, nil)
	buf := captureLog(t)

	rec := doRequest(mw, headerName, keyTwo)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if buf.Len() != 0 {
		t.Fatalf("debug log = %q, want empty", buf.String())
	}
}

func TestDebugOnlyLogsUnknownKeys(t *testing.T) {
	tests := []struct {
		name   string
		values []string
	}{
		{name: "valid key", values: []string{keyOne}},
		{name: "missing header", values: nil},
		{name: "empty header", values: []string{""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, Debug: true}, nil)
			buf := captureLog(t)

			doRequest(mw, headerName, tt.values...)
			if buf.Len() != 0 {
				t.Fatalf("debug log = %q, want empty", buf.String())
			}
		})
	}
}

func TestDebugResponseReturnsExpectedHash(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, DebugResponse: true}, nil)
	buf := captureLog(t)

	rec := doRequest(mw, headerName, keyTwo)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if body := rec.Body.String(); body != "Unauthorized\n" {
		t.Fatalf("body = %q, want %q", body, "Unauthorized\n")
	}
	want := digest(keyTwo)
	if got := rec.Header().Get(responseHashHeader); got != want {
		t.Fatalf("response header %s = %q, want %q", responseHashHeader, got, want)
	}
	if got := rec.Header().Get(responseHashHeader); strings.Contains(got, keyTwo) {
		t.Fatalf("response header leaks the plaintext key: %q", got)
	}
	if buf.Len() != 0 {
		t.Fatalf("debug log = %q, want empty", buf.String())
	}
}

func TestDebugResponseMissingHeaderChallenge(t *testing.T) {
	for _, tt := range []struct {
		name          string
		debug         bool
		debugResponse bool
	}{
		{name: "off/off", debug: false, debugResponse: false},
		{name: "debug only", debug: true, debugResponse: false},
		{name: "response only", debug: false, debugResponse: true},
		{name: "both", debug: true, debugResponse: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mw := newMiddleware(t, &Config{
				Keys:          []string{digest(keyOne)},
				Debug:         tt.debug,
				DebugResponse: tt.debugResponse,
			}, nil)
			buf := captureLog(t)

			rec := doRequest(mw, headerName)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if body := rec.Body.String(); body != "Unauthorized\n" {
				t.Fatalf("body = %q, want %q", body, "Unauthorized\n")
			}
			if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
			}
			if tt.debugResponse {
				want := `ApiKey header="X-API-Key"`
				if got := rec.Header().Get(authenticateHeader); got != want {
					t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, want)
				}
			} else if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
			}
			if logs := buf.String(); logs != "" {
				t.Fatalf("debug log = %q, want empty", logs)
			}
		})
	}
}

func TestDebugResponseChallengeUsesConfiguredHeaderName(t *testing.T) {
	tests := []struct {
		name       string
		headerName string
		want       string
	}{
		{name: "default", headerName: "", want: `ApiKey header="X-API-Key"`},
		{name: "custom", headerName: "X-Custom-Key", want: `ApiKey header="X-Custom-Key"`},
		{name: "trimmed custom", headerName: "  x-custom-key  ", want: `ApiKey header="x-custom-key"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mw := newMiddleware(t, &Config{
				HeaderName:    tt.headerName,
				Keys:          []string{digest(keyOne)},
				DebugResponse: true,
			}, nil)

			rec := doRequest(mw, headerName)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if got := rec.Header().Get(authenticateHeader); got != tt.want {
				t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, tt.want)
			}
		})
	}
}

func TestDebugResponseChallengeNotSentForEmptyHeader(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, DebugResponse: true}, nil)
	buf := captureLog(t)

	rec := doRequest(mw, headerName, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
	}
	if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
	}
	if buf.Len() != 0 {
		t.Fatalf("debug log = %q, want empty", buf.String())
	}
}

func TestDebugResponseDisabledByDefault(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}}, nil)
	buf := captureLog(t)

	rec := doRequest(mw, headerName, keyTwo)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
	}
	if buf.Len() != 0 {
		t.Fatalf("debug log = %q, want empty", buf.String())
	}
}

func TestDebugCombinationMatrixUnknownKey(t *testing.T) {
	combinations := []struct {
		name          string
		debug         bool
		debugResponse bool
	}{
		{name: "off/off", debug: false, debugResponse: false},
		{name: "debug only", debug: true, debugResponse: false},
		{name: "response only", debug: false, debugResponse: true},
		{name: "both", debug: true, debugResponse: true},
	}

	for _, tt := range combinations {
		t.Run(tt.name, func(t *testing.T) {
			mw := newMiddleware(t, &Config{
				Keys:          []string{digest(keyOne)},
				Debug:         tt.debug,
				DebugResponse: tt.debugResponse,
			}, nil)
			buf := captureLog(t)

			rec := doRequest(mw, headerName, keyTwo)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if body := rec.Body.String(); body != "Unauthorized\n" {
				t.Fatalf("body = %q, want %q", body, "Unauthorized\n")
			}

			gotHeader := rec.Header().Get(responseHashHeader)
			if tt.debugResponse {
				if want := digest(keyTwo); gotHeader != want {
					t.Fatalf("response header %s = %q, want %q", responseHashHeader, gotHeader, want)
				}
				if strings.Contains(gotHeader, keyTwo) {
					t.Fatalf("response header leaks the plaintext key: %q", gotHeader)
				}
			} else if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
			}
			if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
			}

			logs := buf.String()
			if tt.debug {
				want := "WARN Unknown API key SHA256: " + hashHex(keyTwo)
				if !strings.Contains(logs, want) {
					t.Fatalf("debug log = %q, want it to contain %q", logs, want)
				}
				if strings.Contains(logs, keyTwo) {
					t.Fatalf("debug log leaks the plaintext key: %q", logs)
				}
			} else if logs != "" {
				t.Fatalf("debug log = %q, want empty", logs)
			}
		})
	}
}

func TestDebugCombinationMatrixValidKey(t *testing.T) {
	for _, tt := range []struct {
		name          string
		debug         bool
		debugResponse bool
	}{
		{name: "off/off", debug: false, debugResponse: false},
		{name: "debug only", debug: true, debugResponse: false},
		{name: "response only", debug: false, debugResponse: true},
		{name: "both", debug: true, debugResponse: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nextCalled := false
			mw := newMiddleware(t, &Config{
				Keys:          []string{digest(keyOne)},
				Debug:         tt.debug,
				DebugResponse: tt.debugResponse,
			}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusNoContent)
			}))
			buf := captureLog(t)

			rec := doRequest(mw, headerName, keyOne)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
			}
			if !nextCalled {
				t.Fatal("next handler was not called for a valid key")
			}
			if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
			}
			if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
			}
			if logs := buf.String(); logs != "" {
				t.Fatalf("debug log = %q, want empty", logs)
			}
		})
	}
}

func TestDebugAndDebugResponseAreIndependent(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, Debug: true, DebugResponse: true}, nil)
	buf := captureLog(t)

	rec := doRequest(mw, headerName, keyTwo)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	want := digest(keyTwo)
	if got := rec.Header().Get(responseHashHeader); got != want {
		t.Fatalf("response header %s = %q, want %q", responseHashHeader, got, want)
	}
	if wantLog := "WARN Unknown API key SHA256: " + hashHex(keyTwo); !strings.Contains(buf.String(), wantLog) {
		t.Fatalf("debug log = %q, want it to contain %q", buf.String(), wantLog)
	}
}

func TestDebugResponseNotReturnedForValidKey(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, DebugResponse: true}, nil)

	rec := doRequest(mw, headerName, keyOne)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
	}
}

func TestDebugResponseNotReturnedForMalformedHeaders(t *testing.T) {
	tests := []struct {
		name          string
		values        []string
		wantChallenge bool
	}{
		{name: "missing", values: nil, wantChallenge: true},
		{name: "empty", values: []string{""}},
		{name: "oversized", values: []string{strings.Repeat("a", maxKeyLength+1)}},
		{name: "valid and invalid", values: []string{keyOne, keyTwo}},
		{name: "valid twice", values: []string{keyOne, keyOne}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, Debug: true, DebugResponse: true}, nil)
			buf := captureLog(t)

			rec := doRequest(mw, headerName, tt.values...)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
			}
			if tt.wantChallenge {
				want := `ApiKey header="X-API-Key"`
				if got := rec.Header().Get(authenticateHeader); got != want {
					t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, want)
				}
			} else if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
			}
			if buf.Len() != 0 {
				t.Fatalf("debug log = %q, want empty", buf.String())
			}
		})
	}
}

func TestNewDoesNotLogConfig(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	_, err := New(context.Background(), http.NotFoundHandler(), &Config{
		Keys:  []string{digest(keyOne)},
		Debug: true,
	}, "test")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("New() logged configuration: %q", buf.String())
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	longHash := hashPrefix + strings.Repeat("a", sha256.Size*2+2)
	tests := []struct {
		name    string
		cfg     *Config
		wantErr string
	}{
		{name: "nil config", cfg: nil, wantErr: "configuration is nil"},
		{name: "no keys", cfg: &Config{}, wantErr: "at least one key hash"},
		{name: "empty key", cfg: &Config{Keys: []string{""}}, wantErr: "is empty"},
		{name: "blank key", cfg: &Config{Keys: []string{"   "}}, wantErr: "is empty"},
		{name: "plaintext key", cfg: &Config{Keys: []string{keyOne}}, wantErr: "plaintext keys are not accepted"},
		{name: "wrong prefix", cfg: &Config{Keys: []string{"md5:" + hashHex(keyOne)}}, wantErr: `must start with "sha256:"`},
		{name: "uppercase prefix", cfg: &Config{Keys: []string{"SHA256:" + hashHex(keyOne)}}, wantErr: `must start with "sha256:"`},
		{name: "hash only prefix", cfg: &Config{Keys: []string{hashPrefix}}, wantErr: "64 hex characters"},
		{name: "short hash", cfg: &Config{Keys: []string{hashPrefix + "abcd"}}, wantErr: "64 hex characters"},
		{name: "long hash", cfg: &Config{Keys: []string{longHash}}, wantErr: "64 hex characters"},
		{name: "non-hex hash", cfg: &Config{Keys: []string{hashPrefix + strings.Repeat("z", 64)}}, wantErr: "non-hex"},
		{name: "empty entry in list", cfg: &Config{Keys: []string{digest(keyOne), " "}}, wantErr: "is empty"},
		{name: "invalid header name", cfg: &Config{HeaderName: "X API Key", Keys: []string{digest(keyOne)}}, wantErr: "headerName"},
		{name: "colon in header name", cfg: &Config{HeaderName: "X-API-Key:", Keys: []string{digest(keyOne)}}, wantErr: "headerName"},
		{name: "header injection", cfg: &Config{HeaderName: "X-API-Key\r\nX-Injected", Keys: []string{digest(keyOne)}}, wantErr: "headerName"},
		{name: "oversized realm", cfg: &Config{BasicAuthRealm: strings.Repeat("a", maxBasicAuthRealmLength+1), Keys: []string{digest(keyOne)}}, wantErr: "basicAuthRealm"},
		{name: "realm newline", cfg: &Config{BasicAuthRealm: "line\nbreak", Keys: []string{digest(keyOne)}}, wantErr: "basicAuthRealm"},
		{name: "realm carriage return", cfg: &Config{BasicAuthRealm: "line\rbreak", Keys: []string{digest(keyOne)}}, wantErr: "basicAuthRealm"},
		{name: "realm inner control character", cfg: &Config{BasicAuthRealm: "a\tb", Keys: []string{digest(keyOne)}}, wantErr: "basicAuthRealm"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(context.Background(), http.NotFoundHandler(), tt.cfg, "test")
			if err == nil {
				t.Fatalf("New() error = nil, want error containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("New() error = %q, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestConfigErrorsDoNotLeakPlaintext(t *testing.T) {
	const secret = "super-secret-plaintext-key"

	_, err := New(context.Background(), http.NotFoundHandler(), &Config{Keys: []string{secret}}, "test")
	if err == nil {
		t.Fatal("New() error = nil, want error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("New() error leaks the plaintext key: %v", err)
	}
}

func TestCreateConfigDefaults(t *testing.T) {
	cfg := CreateConfig()
	if cfg.HeaderName != defaultHeaderName {
		t.Fatalf("HeaderName = %q, want %q", cfg.HeaderName, defaultHeaderName)
	}
	if cfg.Debug {
		t.Fatal("Debug = true, want false")
	}
	if cfg.DebugResponse {
		t.Fatal("DebugResponse = true, want false")
	}
	if cfg.BasicAuth {
		t.Fatal("BasicAuth = true, want false")
	}
	if cfg.BasicAuthResponse == nil || !*cfg.BasicAuthResponse {
		t.Fatalf("BasicAuthResponse = %v, want true", cfg.BasicAuthResponse)
	}
	if cfg.BasicAuthRealm != defaultBasicAuthRealm {
		t.Fatalf("BasicAuthRealm = %q, want %q", cfg.BasicAuthRealm, defaultBasicAuthRealm)
	}
	if len(cfg.Keys) != 0 {
		t.Fatalf("len(Keys) = %d, want 0", len(cfg.Keys))
	}
}

func TestDefaultHeaderName(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}}, nil)

	rec := doRequest(mw, defaultHeaderName, keyOne)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestCustomHeaderName(t *testing.T) {
	const custom = "X-Custom-Key"
	mw := newMiddleware(t, &Config{HeaderName: custom, Keys: []string{digest(keyOne)}}, nil)

	if rec := doRequest(mw, custom, keyOne); rec.Code != http.StatusNoContent {
		t.Fatalf("custom header status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if rec := doRequest(mw, defaultHeaderName, keyOne); rec.Code != http.StatusUnauthorized {
		t.Fatalf("default header status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestHeaderNameIsCaseInsensitive(t *testing.T) {
	mw := newMiddleware(t, &Config{HeaderName: "x-api-key", Keys: []string{digest(keyOne)}}, nil)

	rec := doRequest(mw, "X-API-Key", keyOne)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestKeyIsCaseSensitive(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}}, nil)

	rec := doRequest(mw, headerName, strings.ToUpper(keyOne))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestUppercaseHexIsAccepted(t *testing.T) {
	cfg := &Config{Keys: []string{hashPrefix + strings.ToUpper(hashHex(keyOne))}}
	mw := newMiddleware(t, cfg, nil)

	rec := doRequest(mw, headerName, keyOne)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestUnauthorizedResponse(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}}, nil)

	rec := doRequest(mw, headerName, keyTwo)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if body := rec.Body.String(); body != "Unauthorized\n" {
		t.Fatalf("body = %q, want %q", body, "Unauthorized\n")
	}
	if strings.Contains(rec.Body.String(), keyTwo) {
		t.Fatal("response body leaks the plaintext key")
	}
}

func basicHeaderValue(username, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}

func doHeaderRequest(mw http.Handler, headers map[string][]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/resource", nil)
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	return rec
}

func TestBasicAuthDisabledIgnoresAuthorization(t *testing.T) {
	nextCalled := false
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("any-user", keyOne)},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if nextCalled {
		t.Fatal("next handler was called for Basic auth while basicAuth is disabled")
	}
	if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
	}

	// The API key header still works on its own.
	rec = doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("any-user", keyOne)},
		headerName:      {keyOne},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status with key header = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestBasicAuthAllowsAnyUsername(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, BasicAuth: true}, nil)

	for _, username := range []string{"alice", "", "admin", "user with spaces", "ümlaut", "ROLE-admin"} {
		t.Run(username, func(t *testing.T) {
			rec := doHeaderRequest(mw, map[string][]string{
				"Authorization": {basicHeaderValue(username, keyOne)},
			})
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
			}
			if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
			}
		})
	}
}

func TestBasicAuthSchemeIsCaseInsensitive(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, BasicAuth: true}, nil)

	for _, scheme := range []string{"Basic", "basic", "BASIC", "bAsIc"} {
		t.Run(scheme, func(t *testing.T) {
			rec := doHeaderRequest(mw, map[string][]string{
				"Authorization": {scheme + " " + base64.StdEncoding.EncodeToString([]byte("user:"+keyOne))},
			})
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
			}
		})
	}
}

func TestBasicAuthPasswordKeepsColons(t *testing.T) {
	const colonKey = "part-one:part-two:part-three"
	mw := newMiddleware(t, &Config{Keys: []string{digest(colonKey)}, BasicAuth: true}, nil)

	rec := doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("some-user", colonKey)},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestBasicAuthUnknownPasswordChallenges(t *testing.T) {
	nextCalled := false
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, BasicAuth: true}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	}))

	rec := doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("alice", keyTwo)},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if nextCalled {
		t.Fatal("next handler was called for an unknown Basic password")
	}
	if body := rec.Body.String(); body != "Unauthorized\n" {
		t.Fatalf("body = %q, want %q", body, "Unauthorized\n")
	}
	if got := rec.Header().Get(authenticateHeader); got != defaultBasicChallenge {
		t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, defaultBasicChallenge)
	}
	if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
	}
	body := rec.Body.String()
	if strings.Contains(body, keyTwo) || strings.Contains(body, "alice") {
		t.Fatalf("response body leaks credentials: %q", body)
	}
}

func TestBasicAuthDebugCombinationMatrix(t *testing.T) {
	for _, tt := range []struct {
		name          string
		debug         bool
		debugResponse bool
	}{
		{name: "off/off", debug: false, debugResponse: false},
		{name: "debug only", debug: true, debugResponse: false},
		{name: "response only", debug: false, debugResponse: true},
		{name: "both", debug: true, debugResponse: true},
	} {
		t.Run(tt.name+"/valid", func(t *testing.T) {
			mw := newMiddleware(t, &Config{
				Keys:          []string{digest(keyOne)},
				BasicAuth:     true,
				Debug:         tt.debug,
				DebugResponse: tt.debugResponse,
			}, nil)
			buf := captureLog(t)

			rec := doHeaderRequest(mw, map[string][]string{
				"Authorization": {basicHeaderValue("alice", keyOne)},
			})
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
			}
			if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
			}
			if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
			}
			if logs := buf.String(); logs != "" {
				t.Fatalf("debug log = %q, want empty", logs)
			}
		})

		t.Run(tt.name+"/unknown", func(t *testing.T) {
			mw := newMiddleware(t, &Config{
				Keys:          []string{digest(keyOne)},
				BasicAuth:     true,
				Debug:         tt.debug,
				DebugResponse: tt.debugResponse,
			}, nil)
			buf := captureLog(t)

			rec := doHeaderRequest(mw, map[string][]string{
				"Authorization": {basicHeaderValue("alice", keyTwo)},
			})
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if body := rec.Body.String(); body != "Unauthorized\n" {
				t.Fatalf("body = %q, want %q", body, "Unauthorized\n")
			}
			if got := rec.Header().Get(authenticateHeader); got != defaultBasicChallenge {
				t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, defaultBasicChallenge)
			}

			gotHeader := rec.Header().Get(responseHashHeader)
			if tt.debugResponse {
				if want := digest(keyTwo); gotHeader != want {
					t.Fatalf("response header %s = %q, want %q", responseHashHeader, gotHeader, want)
				}
			} else if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
			}

			logs := buf.String()
			if tt.debug {
				want := "WARN Unknown API key SHA256: " + hashHex(keyTwo)
				if !strings.Contains(logs, want) {
					t.Fatalf("debug log = %q, want it to contain %q", logs, want)
				}
			} else if logs != "" {
				t.Fatalf("debug log = %q, want empty", logs)
			}
			for _, leaked := range []string{"alice", keyTwo} {
				if strings.Contains(logs, leaked) {
					t.Fatalf("debug log = %q leaks %q", logs, leaked)
				}
				if strings.Contains(gotHeader, leaked) {
					t.Fatalf("response header = %q leaks %q", gotHeader, leaked)
				}
			}
		})
	}
}

func TestBasicAuthMalformedCredentialsChallenge(t *testing.T) {
	oversizedPassword := basicHeaderValue("user", strings.Repeat("a", maxKeyLength+1))
	oversizedHeader := "Basic " + strings.Repeat("A", maxBasicAuthHeaderLength)
	tests := []struct {
		name   string
		values []string
	}{
		{name: "missing colon", values: []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("no-colon"))}},
		{name: "empty password", values: []string{basicHeaderValue("user", "")}},
		{name: "bad base64", values: []string{"Basic !!!not-base64!!!"}},
		{name: "empty credentials", values: []string{"Basic "}},
		{name: "scheme only", values: []string{"Basic"}},
		{name: "oversized password", values: []string{oversizedPassword}},
		{name: "oversized header", values: []string{oversizedHeader}},
		{name: "repeated authorization", values: []string{basicHeaderValue("alice", keyOne), basicHeaderValue("alice", keyOne)}},
		{name: "basic and bearer", values: []string{basicHeaderValue("alice", keyOne), "Bearer token"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nextCalled := false
			mw := newMiddleware(t, &Config{
				Keys:          []string{digest(keyOne)},
				BasicAuth:     true,
				Debug:         true,
				DebugResponse: true,
			}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			}))
			buf := captureLog(t)

			rec := doHeaderRequest(mw, map[string][]string{
				"Authorization": tt.values,
			})
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if nextCalled {
				t.Fatal("next handler was called for malformed Basic credentials")
			}
			if body := rec.Body.String(); body != "Unauthorized\n" {
				t.Fatalf("body = %q, want %q", body, "Unauthorized\n")
			}
			if got := rec.Header().Get(authenticateHeader); got != defaultBasicChallenge {
				t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, defaultBasicChallenge)
			}
			if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
				t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
			}
			if logs := buf.String(); logs != "" {
				t.Fatalf("debug log = %q, want empty", logs)
			}
		})
	}
}

func TestBasicAuthTakesPrecedenceOverKeyHeader(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, BasicAuth: true}, nil)

	// Unknown Basic password is rejected even with a valid key header.
	rec := doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("alice", keyTwo)},
		headerName:      {keyOne},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if got := rec.Header().Get(authenticateHeader); got != defaultBasicChallenge {
		t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, defaultBasicChallenge)
	}

	// Valid Basic password is accepted even with an invalid key header.
	rec = doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("alice", keyOne)},
		headerName:      {keyTwo},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}

	// Malformed Basic credentials do not fall back to the key header.
	rec = doHeaderRequest(mw, map[string][]string{
		"Authorization": {"Basic !!!"},
		headerName:      {keyOne},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if got := rec.Header().Get(authenticateHeader); got != defaultBasicChallenge {
		t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, defaultBasicChallenge)
	}
}

func TestBasicAuthNoBasicRequestKeepsHeaderBehaviour(t *testing.T) {
	mw := newMiddleware(t, &Config{Keys: []string{digest(keyOne)}, BasicAuth: true, DebugResponse: true}, nil)

	// No Authorization and no key header: old behavior applies even with
	// basicAuth enabled. No Basic challenge, only the ApiKey hint.
	rec := doHeaderRequest(mw, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if got := rec.Header().Get(authenticateHeader); got != `ApiKey header="X-API-Key"` {
		t.Fatalf("response header %s = %q, want ApiKey challenge", authenticateHeader, got)
	}
	if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
	}

	// A non-Basic Authorization header does not trigger the Basic path; with
	// no key header the debugResponse ApiKey hint still applies.
	rec = doHeaderRequest(mw, map[string][]string{
		"Authorization": {"Bearer token"},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if got := rec.Header().Get(authenticateHeader); got != `ApiKey header="X-API-Key"` {
		t.Fatalf("response header %s = %q, want ApiKey challenge", authenticateHeader, got)
	}

	// The regular key header still authenticates when no Authorization is sent.
	rec = doHeaderRequest(mw, map[string][]string{
		"Authorization": {"Bearer token"},
		headerName:      {keyOne},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	rec = doHeaderRequest(mw, map[string][]string{
		headerName: {keyOne},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestBasicAuthRealmDefaultAndWhitespaceFallback(t *testing.T) {
	for _, tt := range []struct {
		name  string
		realm string
	}{
		{name: "omitted", realm: ""},
		{name: "spaces only", realm: "   "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mw := newMiddleware(t, &Config{
				Keys:           []string{digest(keyOne)},
				BasicAuth:      true,
				BasicAuthRealm: tt.realm,
			}, nil)

			rec := doHeaderRequest(mw, map[string][]string{
				"Authorization": {basicHeaderValue("user", keyTwo)},
			})
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			want := `Basic realm="The Doors of Durin, Lord of Moria. Speak, friend, and enter."`
			if got := rec.Header().Get(authenticateHeader); got != want {
				t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, want)
			}
		})
	}
}

func TestBasicAuthRealmCustomOnlyChangesChallengeText(t *testing.T) {
	const realm = "Mellon"
	mw := newMiddleware(t, &Config{
		Keys:           []string{digest(keyOne)},
		BasicAuth:      true,
		BasicAuthRealm: realm,
		Debug:          true,
		DebugResponse:  true,
	}, nil)
	buf := captureLog(t)

	// Unknown Basic password: custom realm in the challenge, everything else
	// unchanged (generic body, hash header, log hash).
	rec := doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("user", keyTwo)},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	wantChallenge := `Basic realm="Mellon"`
	if got := rec.Header().Get(authenticateHeader); got != wantChallenge {
		t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, wantChallenge)
	}
	if body := rec.Body.String(); body != "Unauthorized\n" {
		t.Fatalf("body = %q, want %q", body, "Unauthorized\n")
	}
	if got := rec.Header().Get(responseHashHeader); got != digest(keyTwo) {
		t.Fatalf("response header %s = %q, want %q", responseHashHeader, got, digest(keyTwo))
	}
	logs := buf.String()
	if want := "WARN Unknown API key SHA256: " + hashHex(keyTwo); !strings.Contains(logs, want) {
		t.Fatalf("debug log = %q, want it to contain %q", logs, want)
	}
	if strings.Contains(logs, realm) || strings.Contains(rec.Body.String(), realm) {
		t.Fatalf("realm text leaked into body or log: log=%q body=%q", logs, rec.Body.String())
	}

	// Valid Basic password: no challenge at all.
	rec = doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("user", keyOne)},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
	}

	// Requests without any Basic header get no Basic challenge, even with no
	// credentials at all; debugResponse keeps the old ApiKey hint. The custom
	// realm never leaks into body, hash header, or log.
	before := buf.Len()
	rec = doHeaderRequest(mw, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if got := rec.Header().Get(authenticateHeader); got != `ApiKey header="X-API-Key"` {
		t.Fatalf("response header %s = %q, want ApiKey challenge", authenticateHeader, got)
	}
	if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
	}
	if newLogs := string(buf.Bytes()[before:]); newLogs != "" {
		t.Fatalf("debug log = %q, want empty", newLogs)
	}

	// Malformed Basic credentials also use the custom realm.
	rec = doHeaderRequest(mw, map[string][]string{
		"Authorization": {"Basic !!!"},
	})
	if got := rec.Header().Get(authenticateHeader); got != wantChallenge {
		t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, wantChallenge)
	}

	// BasicAuth disabled: the custom realm never appears.
	disabled := newMiddleware(t, &Config{
		Keys:           []string{digest(keyOne)},
		BasicAuthRealm: realm,
	}, nil)
	rec = doHeaderRequest(disabled, map[string][]string{
		"Authorization": {basicHeaderValue("user", keyTwo)},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
	}
}

func TestBasicAuthRealmQuotesAndBackslashes(t *testing.T) {
	mw := newMiddleware(t, &Config{
		Keys:           []string{digest(keyOne)},
		BasicAuth:      true,
		BasicAuthRealm: `  Say "Mellon" \ now  `,
	}, nil)

	rec := doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("user", keyTwo)},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	want := `Basic realm="Say \"Mellon\" \\ now"`
	if got := rec.Header().Get(authenticateHeader); got != want {
		t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, want)
	}
}

func TestBasicAuthRealmMaxLengthBoundary(t *testing.T) {
	realm := strings.Repeat("a", maxBasicAuthRealmLength)
	mw := newMiddleware(t, &Config{
		Keys:           []string{digest(keyOne)},
		BasicAuth:      true,
		BasicAuthRealm: realm,
	}, nil)

	rec := doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("user", keyTwo)},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if want := `Basic realm="` + realm + `"`; rec.Header().Get(authenticateHeader) != want {
		t.Fatalf("response header %s = %q, want %q", authenticateHeader, rec.Header().Get(authenticateHeader), want)
	}
}

func TestBasicAuthResponseDefaultsToChallenge(t *testing.T) {
	for _, tt := range []struct {
		name  string
		value *bool
	}{
		{name: "omitted"},
		{name: "explicit true", value: boolPtr(true)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mw := newMiddleware(t, &Config{
				Keys:              []string{digest(keyOne)},
				BasicAuth:         true,
				BasicAuthResponse: tt.value,
			}, nil)

			rec := doHeaderRequest(mw, map[string][]string{
				"Authorization": {basicHeaderValue("alice", keyTwo)},
			})
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if got := rec.Header().Get(authenticateHeader); got != defaultBasicChallenge {
				t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, defaultBasicChallenge)
			}
		})
	}
}

func TestBasicAuthResponseDisabledSuppressesOnlyChallenge(t *testing.T) {
	const realm = "Mellon"
	mw := newMiddleware(t, &Config{
		Keys:              []string{digest(keyOne)},
		BasicAuth:         true,
		BasicAuthResponse: boolPtr(false),
		BasicAuthRealm:    realm,
		Debug:             true,
		DebugResponse:     true,
	}, nil)
	buf := captureLog(t)

	// Unknown password still gets the hash header and log line, but no Basic
	// challenge and no leak of credentials or realm.
	before := buf.Len()
	rec := doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("alice", keyTwo)},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if body := rec.Body.String(); body != "Unauthorized\n" {
		t.Fatalf("body = %q, want %q", body, "Unauthorized\n")
	}
	if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
	}
	if got := rec.Header().Get(responseHashHeader); got != digest(keyTwo) {
		t.Fatalf("response header %s = %q, want %q", responseHashHeader, got, digest(keyTwo))
	}
	newLogs := string(buf.Bytes()[before:])
	if want := "WARN Unknown API key SHA256: " + hashHex(keyTwo); !strings.Contains(newLogs, want) {
		t.Fatalf("debug log = %q, want it to contain %q", newLogs, want)
	}
	for _, leaked := range []string{"alice", keyTwo, realm} {
		if strings.Contains(newLogs, leaked) || strings.Contains(rec.Header().Get(responseHashHeader), leaked) || strings.Contains(rec.Body.String(), leaked) {
			t.Fatalf("disabled Basic response leaked %q: log=%q headers=%v body=%q", leaked, newLogs, rec.Header(), rec.Body.String())
		}
	}

	// Valid Basic credentials are still accepted and forwarded unchanged.
	before = buf.Len()
	rec = doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("alice", keyOne)},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
	}
	if newLogs := string(buf.Bytes()[before:]); newLogs != "" {
		t.Fatalf("debug log = %q, want empty", newLogs)
	}

	// Precedence of Basic over the key header is unchanged.
	rec = doHeaderRequest(mw, map[string][]string{
		"Authorization": {basicHeaderValue("alice", keyTwo)},
		headerName:      {keyOne},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", authenticateHeader, values)
	}
	if got := rec.Header().Get(responseHashHeader); got != digest(keyTwo) {
		t.Fatalf("response header %s = %q, want %q", responseHashHeader, got, digest(keyTwo))
	}

	// Malformed Basic credentials stay silent and get no challenge.
	for _, value := range []string{"Basic !!!", "Basic", "Basic " + base64.StdEncoding.EncodeToString([]byte("no-colon"))} {
		before = buf.Len()
		rec = doHeaderRequest(mw, map[string][]string{
			"Authorization": {value},
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status for %q = %d, want %d", value, rec.Code, http.StatusUnauthorized)
		}
		if body := rec.Body.String(); body != "Unauthorized\n" {
			t.Fatalf("body for %q = %q, want %q", value, body, "Unauthorized\n")
		}
		if values := rec.Header().Values(authenticateHeader); len(values) != 0 {
			t.Fatalf("response header %s for %q = %q, want absent", authenticateHeader, value, values)
		}
		if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
			t.Fatalf("response header %s for %q = %q, want absent", responseHashHeader, value, values)
		}
		if newLogs := string(buf.Bytes()[before:]); newLogs != "" {
			t.Fatalf("debug log for %q = %q, want empty", value, newLogs)
		}
	}

	// Requests without a Basic Authorization header keep normal key-header
	// behavior, including the ApiKey hint under debugResponse.
	before = buf.Len()
	rec = doHeaderRequest(mw, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if got := rec.Header().Get(authenticateHeader); got != `ApiKey header="X-API-Key"` {
		t.Fatalf("response header %s = %q, want ApiKey hint", authenticateHeader, got)
	}
	if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
		t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
	}
	if newLogs := string(buf.Bytes()[before:]); newLogs != "" {
		t.Fatalf("debug log = %q, want empty", newLogs)
	}
	rec = doHeaderRequest(mw, map[string][]string{
		headerName: {keyOne},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status with key header = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

// TestBehaviourMatrix checks the compact text matrix (SDD.md, section 3.1):
// every config combination of debug/debugResponse/basicAuth against every
// request class.
func TestBehaviourMatrix(t *testing.T) {
	type matrixExpect struct {
		status     int
		challenge  string
		hashHeader bool
		log        bool
	}

	apiKeyChallenge := func(debugResponse bool) string {
		if debugResponse {
			return `ApiKey header="X-API-Key"`
		}
		return ""
	}

	for _, cfg := range []struct {
		name          string
		debug         bool
		debugResponse bool
		basicAuth     bool
	}{
		{name: "off/off/basic-off"},
		{name: "debug/basic-off", debug: true},
		{name: "response/basic-off", debugResponse: true},
		{name: "both/basic-off", debug: true, debugResponse: true},
		{name: "off/off/basic-on", basicAuth: true},
		{name: "debug/basic-on", debug: true, basicAuth: true},
		{name: "response/basic-on", debugResponse: true, basicAuth: true},
		{name: "both/basic-on", debug: true, debugResponse: true, basicAuth: true},
	} {
		t.Run(cfg.name, func(t *testing.T) {
			buf := captureLog(t)
			nextCalled := false
			mw := newMiddleware(t, &Config{
				Keys:          []string{digest(keyOne)},
				Debug:         cfg.debug,
				DebugResponse: cfg.debugResponse,
				BasicAuth:     cfg.basicAuth,
			}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusNoContent)
			}))

			apiKeyMissingHeader := matrixExpect{status: 401, challenge: apiKeyChallenge(cfg.debugResponse)}
			valid := matrixExpect{status: 204}
			unknown := matrixExpect{status: 401, hashHeader: cfg.debugResponse, log: cfg.debug}
			invalid := matrixExpect{status: 401}
			basicValid := valid
			basicUnknown := matrixExpect{status: 401, challenge: defaultBasicChallenge, hashHeader: cfg.debugResponse, log: cfg.debug}
			basicMalformed := matrixExpect{status: 401, challenge: defaultBasicChallenge}
			if !cfg.basicAuth {
				basicValid = apiKeyMissingHeader
				basicUnknown = apiKeyMissingHeader
				basicMalformed = apiKeyMissingHeader
			}

			// When Basic is disabled, the Authorization header is ignored and
			// only the X-API-Key header decides; when enabled, Basic wins only
			// for requests that actually carry a Basic Authorization header.
			// Requests without one always keep the normal key-header behavior.
			basicValidWithUnknownKey := unknown
			basicUnknownWithValidKey := valid
			malformedBasicWithValidKey := valid
			if cfg.basicAuth {
				basicValidWithUnknownKey = basicValid
				basicUnknownWithValidKey = basicUnknown
				malformedBasicWithValidKey = basicMalformed
			}

			rows := []struct {
				name    string
				headers map[string][]string
				want    matrixExpect
			}{
				{name: "no credentials", headers: nil, want: apiKeyMissingHeader},
				{name: "unknown key header", headers: map[string][]string{headerName: {keyTwo}}, want: unknown},
				{name: "valid key header", headers: map[string][]string{headerName: {keyOne}}, want: valid},
				{name: "empty key header", headers: map[string][]string{headerName: {""}}, want: invalid},
				{name: "repeated valid key header", headers: map[string][]string{headerName: {keyOne, keyOne}}, want: invalid},
				{name: "oversized key header", headers: map[string][]string{headerName: {strings.Repeat("a", maxKeyLength+1)}}, want: invalid},
				{name: "bearer only", headers: map[string][]string{"Authorization": {"Bearer token"}}, want: apiKeyMissingHeader},
				{name: "bearer with valid key header", headers: map[string][]string{"Authorization": {"Bearer token"}, headerName: {keyOne}}, want: valid},
				{name: "bearer with unknown key header", headers: map[string][]string{"Authorization": {"Bearer token"}, headerName: {keyTwo}}, want: unknown},
				{name: "basic valid password", headers: map[string][]string{"Authorization": {basicHeaderValue("alice", keyOne)}}, want: basicValid},
				{name: "basic unknown password", headers: map[string][]string{"Authorization": {basicHeaderValue("alice", keyTwo)}}, want: basicUnknown},
				{name: "basic malformed", headers: map[string][]string{"Authorization": {"Basic !!!not-base64!!!"}}, want: basicMalformed},
				{name: "repeated basic headers", headers: map[string][]string{"Authorization": {basicHeaderValue("alice", keyOne), basicHeaderValue("alice", keyOne)}}, want: basicMalformed},
				{name: "basic valid with unknown key header", headers: map[string][]string{"Authorization": {basicHeaderValue("alice", keyOne)}, headerName: {keyTwo}}, want: basicValidWithUnknownKey},
				{name: "basic unknown with valid key header", headers: map[string][]string{"Authorization": {basicHeaderValue("alice", keyTwo)}, headerName: {keyOne}}, want: basicUnknownWithValidKey},
				{name: "basic malformed with valid key header", headers: map[string][]string{"Authorization": {"Basic !!!"}, headerName: {keyOne}}, want: malformedBasicWithValidKey},
			}

			for _, row := range rows {
				t.Run(row.name, func(t *testing.T) {
					nextCalled = false
					before := buf.Len()
					rec := doHeaderRequest(mw, row.headers)
					if rec.Code != row.want.status {
						t.Fatalf("status = %d, want %d", rec.Code, row.want.status)
					}
					if nextCalled != (row.want.status == http.StatusNoContent) {
						t.Fatalf("next handler called = %v, want %v", nextCalled, row.want.status == http.StatusNoContent)
					}
					if row.want.status == http.StatusUnauthorized {
						if body := rec.Body.String(); body != "Unauthorized\n" {
							t.Fatalf("body = %q, want %q", body, "Unauthorized\n")
						}
					}
					if got := rec.Header().Get(authenticateHeader); got != row.want.challenge {
						t.Fatalf("response header %s = %q, want %q", authenticateHeader, got, row.want.challenge)
					}
					if row.want.hashHeader {
						if got, want := rec.Header().Get(responseHashHeader), digest(keyTwo); got != want {
							t.Fatalf("response header %s = %q, want %q", responseHashHeader, got, want)
						}
					} else if values := rec.Header().Values(responseHashHeader); len(values) != 0 {
						t.Fatalf("response header %s = %q, want absent", responseHashHeader, values)
					}

					newLogs := string(buf.Bytes()[before:])
					if row.want.log {
						if want := "WARN Unknown API key SHA256: " + hashHex(keyTwo); !strings.Contains(newLogs, want) {
							t.Fatalf("debug log = %q, want it to contain %q", newLogs, want)
						}
					} else if newLogs != "" {
						t.Fatalf("debug log = %q, want empty", newLogs)
					}
					for _, secret := range []string{keyOne, keyTwo, "alice", "dXNlcjp0ZXN0LWtleQ==", "YWxpY2U6"} {
						if strings.Contains(newLogs, secret) {
							t.Fatalf("debug log = %q leaks %q", newLogs, secret)
						}
					}
				})
			}
		})
	}
}
