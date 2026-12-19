// Package hashedapikey is a minimal Traefik middleware that authenticates
// static API keys by comparing their SHA-256 hashes with a configured list.
// Plaintext keys are never accepted in the configuration.
package hashedapikey

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
)

const (
	defaultHeaderName  = "X-API-Key"
	responseHashHeader = "X-API-Key-SHA256"
	authenticateHeader = "WWW-Authenticate"
	hashPrefix         = "sha256:"
	basicAuthScheme    = "Basic"

	// defaultBasicAuthRealm is shown by browsers in their Basic auth dialog.
	defaultBasicAuthRealm = "The Doors of Durin, Lord of Moria. Speak, friend, and enter."

	// maxKeyLength bounds the header value before it is hashed. Real keys are
	// short (32 characters by default); anything larger is rejected as abuse.
	maxKeyLength = 512

	// maxBasicAuthHeaderLength bounds the raw Authorization header before it is
	// decoded, so a huge username cannot force a large allocation.
	maxBasicAuthHeaderLength = 4096

	// maxBasicAuthRealmLength bounds the configured realm text.
	maxBasicAuthRealmLength = 256
)

// Config is the middleware configuration.
type Config struct {
	// HeaderName is the request header that carries the API key.
	// It defaults to "X-API-Key".
	HeaderName string `json:"headerName,omitempty"`

	// Keys is the list of accepted SHA-256 hashes. Every entry must have the
	// form "sha256:<64 hex characters>". Plaintext keys are rejected at startup.
	Keys []string `json:"keys,omitempty"`

	// Debug logs the SHA-256 hash of an unknown key. The key itself is never
	// logged. Keep this disabled in production.
	Debug bool `json:"debug,omitempty"`

	// DebugResponse returns the SHA-256 hash of an unknown key in the response
	// header X-API-Key-SHA256, in the same "sha256:<hex>" form accepted in Keys,
	// and adds a WWW-Authenticate challenge naming the expected header when the
	// API key header is missing. Keep this disabled in production.
	DebugResponse bool `json:"debugResponse,omitempty"`

	// BasicAuth also accepts HTTP Basic authentication. The username is ignored
	// and the password is checked as an API key. BasicAuth only affects requests
	// that actually carry a Basic Authorization header: those are handled only
	// through that header. Requests without one (no Authorization header or a
	// different scheme) keep using HeaderName exactly as when BasicAuth is
	// disabled, and never receive a Basic challenge. Keep this disabled unless
	// a client requires Basic authentication.
	BasicAuth bool `json:"basicAuth,omitempty"`

	// BasicAuthResponse controls the WWW-Authenticate: Basic challenge for a
	// failed Basic request when BasicAuth is enabled. It defaults to true
	// (nil or true sends the challenge). When false, Basic credentials are
	// still accepted and checked and debug/debugResponse still apply, but no
	// Basic challenge is sent. It has no effect without BasicAuth.
	BasicAuthResponse *bool `json:"basicAuthResponse,omitempty"`

	// BasicAuthRealm is the realm text shown in the Basic challenge
	// (WWW-Authenticate: Basic realm="...") when BasicAuth is enabled and a
	// Basic request fails authentication while BasicAuthResponse is enabled.
	// Browsers display it in the login dialog. It does not change the response
	// body, status, hash header, or logs. Defaults to "The Doors of Durin, Lord
	// of Moria. Speak, friend, and enter." Quotes and backslashes are escaped
	// automatically; control characters are rejected at startup.
	BasicAuthRealm string `json:"basicAuthRealm,omitempty"`
}

// CreateConfig returns the default configuration.
func CreateConfig() *Config {
	basicAuthResponse := true
	return &Config{
		HeaderName:        defaultHeaderName,
		BasicAuthResponse: &basicAuthResponse,
		BasicAuthRealm:    defaultBasicAuthRealm,
	}
}

type hashedAPIKey struct {
	next               http.Handler
	headerName         string
	challengeHeader    string
	basicAuthChallenge string
	digests            [][sha256.Size]byte
	debug              bool
	debugResponse      bool
	basicAuth          bool
	basicAuthResponse  bool
}

// New validates the configuration and returns the middleware. Invalid
// configuration fails here, so a route is never served behind a broken check.
func New(_ context.Context, next http.Handler, config *Config, _ string) (http.Handler, error) {
	if config == nil {
		return nil, errors.New("configuration is nil")
	}

	headerName, challengeHeader, err := normalizeHeaderName(config.HeaderName)
	if err != nil {
		return nil, err
	}

	digests, err := parseKeys(config.Keys)
	if err != nil {
		return nil, err
	}

	realm, err := normalizeBasicAuthRealm(config.BasicAuthRealm)
	if err != nil {
		return nil, err
	}

	basicAuthResponse := true
	if config.BasicAuthResponse != nil {
		basicAuthResponse = *config.BasicAuthResponse
	}

	return &hashedAPIKey{
		next:               next,
		headerName:         headerName,
		challengeHeader:    challengeHeader,
		basicAuthChallenge: basicAuthScheme + ` realm="` + quoteRealm(realm) + `"`,
		digests:            digests,
		debug:              config.Debug,
		debugResponse:      config.DebugResponse,
		basicAuth:          config.BasicAuth,
		basicAuthResponse:  basicAuthResponse,
	}, nil
}

// ServeHTTP authenticates the request and forwards it on success.
func (h *hashedAPIKey) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if h.basicAuth {
		if password, ok := basicPassword(req.Header); ok {
			h.serveBasic(rw, req, password)
			return
		}
	}

	values := req.Header.Values(h.headerName)
	if len(values) == 0 {
		if h.debugResponse {
			// Hint which request header carries the key. The token has already
			// been validated, so it is safe inside the quoted parameter.
			rw.Header().Set(authenticateHeader, `ApiKey header="`+h.challengeHeader+`"`)
		}
		unauthorized(rw)
		return
	}
	if len(values) != 1 {
		unauthorized(rw)
		return
	}

	key := values[0]
	if key == "" || len(key) > maxKeyLength {
		unauthorized(rw)
		return
	}

	sum, match := h.matches(key)
	if !match {
		h.reportUnknown(rw, sum)
		unauthorized(rw)
		return
	}

	h.next.ServeHTTP(rw, req)
}

// serveBasic handles a request that carries HTTP Basic credentials: the
// username is ignored and the password is checked as an API key. Every failure
// answers with the Basic challenge when BasicAuthResponse is enabled (the
// default), like a regular basic auth middleware, so a browser shows its login
// dialog again; with BasicAuthResponse disabled the same failures stay plain
// 401. Requests without a Basic Authorization header never call this and keep
// using the regular key header.
func (h *hashedAPIKey) serveBasic(rw http.ResponseWriter, req *http.Request, password string) {
	if password != "" && len(password) <= maxKeyLength {
		sum, match := h.matches(password)
		if match {
			h.next.ServeHTTP(rw, req)
			return
		}
		h.reportUnknown(rw, sum)
	}
	if h.basicAuthResponse {
		rw.Header().Set(authenticateHeader, h.basicAuthChallenge)
	}
	unauthorized(rw)
}

// matches hashes key and compares the digest with every configured hash in
// constant time.
func (h *hashedAPIKey) matches(key string) ([sha256.Size]byte, bool) {
	sum := sha256.Sum256([]byte(key))
	match := 0
	for _, digest := range h.digests {
		match |= subtle.ConstantTimeCompare(sum[:], digest[:])
	}
	return sum, match == 1
}

// reportUnknown applies the debug options to an unknown, non-empty key.
func (h *hashedAPIKey) reportUnknown(rw http.ResponseWriter, sum [sha256.Size]byte) {
	if h.debug {
		// Use the package-level logger: Yaegi (the Traefik plugin
		// interpreter) cannot assign log.Default() to a *log.Logger field.
		log.Printf("WARN Unknown API key SHA256: %s", hex.EncodeToString(sum[:]))
	}
	if h.debugResponse {
		rw.Header().Set(responseHashHeader, hashPrefix+hex.EncodeToString(sum[:]))
	}
}

// basicPassword reports whether the request carries a Basic Authorization
// header and, if so, returns the password part after the first colon. The
// username is ignored and the password may contain further colons. A repeated
// or malformed Basic header still counts as a Basic request with an empty
// password, so the caller answers with a challenge instead of falling back to
// the API key header.
func basicPassword(header http.Header) (string, bool) {
	values := header.Values("Authorization")
	for _, value := range values {
		scheme := value
		rest := ""
		if i := strings.IndexByte(value, ' '); i >= 0 {
			scheme = value[:i]
			rest = strings.TrimSpace(value[i+1:])
		}
		if !strings.EqualFold(scheme, basicAuthScheme) {
			continue
		}
		if len(values) != 1 || len(value) > maxBasicAuthHeaderLength || rest == "" {
			return "", true
		}
		decoded, err := base64.StdEncoding.DecodeString(rest)
		if err != nil {
			return "", true
		}
		credentials := string(decoded)
		i := strings.IndexByte(credentials, ':')
		if i < 0 {
			return "", true
		}
		return credentials[i+1:], true
	}
	return "", false
}

// unauthorized sends a generic 401 without revealing which check failed.
func unauthorized(rw http.ResponseWriter) {
	http.Error(rw, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
}

// normalizeBasicAuthRealm validates the Basic auth realm text. Empty or blank
// input falls back to the default realm.
func normalizeBasicAuthRealm(realm string) (string, error) {
	realm = strings.TrimSpace(realm)
	if realm == "" {
		return defaultBasicAuthRealm, nil
	}
	if len(realm) > maxBasicAuthRealmLength {
		return "", fmt.Errorf("basicAuthRealm must be at most %d bytes", maxBasicAuthRealmLength)
	}
	for i := 0; i < len(realm); i++ {
		if realm[i] < 0x20 || realm[i] == 0x7f {
			return "", errors.New("basicAuthRealm must not contain control characters")
		}
	}
	return realm, nil
}

// quoteRealm escapes a realm for use inside the quoted-string of the
// WWW-Authenticate challenge (RFC 9110 quoted-pair).
func quoteRealm(realm string) string {
	out := make([]byte, 0, len(realm))
	for i := 0; i < len(realm); i++ {
		if realm[i] == '\\' || realm[i] == '"' {
			out = append(out, '\\')
		}
		out = append(out, realm[i])
	}
	return string(out)
}

func normalizeHeaderName(name string) (string, string, error) {
	display := strings.TrimSpace(name)
	if display == "" {
		display = defaultHeaderName
	}
	if !isToken(display) {
		return "", "", fmt.Errorf("invalid headerName %q", name)
	}
	return http.CanonicalHeaderKey(display), display, nil
}

// parseKeys validates every configured hash and decodes it into raw bytes.
// It deliberately accepts nothing but the "sha256:<64 hex>" form.
func parseKeys(keys []string) ([][sha256.Size]byte, error) {
	if len(keys) == 0 {
		return nil, errors.New("at least one key hash is required")
	}

	digests := make([][sha256.Size]byte, 0, len(keys))
	for i, key := range keys {
		key = strings.TrimSpace(key)
		if key == "" {
			return nil, fmt.Errorf("keys[%d] is empty", i)
		}
		if !strings.HasPrefix(key, hashPrefix) {
			return nil, fmt.Errorf("keys[%d] must start with %q; plaintext keys are not accepted", i, hashPrefix)
		}

		raw := key[len(hashPrefix):]
		if len(raw) != sha256.Size*2 {
			return nil, fmt.Errorf("keys[%d] must contain exactly %d hex characters after %q", i, sha256.Size*2, hashPrefix)
		}

		decoded, err := hex.DecodeString(raw)
		if err != nil {
			return nil, fmt.Errorf("keys[%d] contains non-hex characters after %q", i, hashPrefix)
		}

		var digest [sha256.Size]byte
		copy(digest[:], decoded)
		digests = append(digests, digest)
	}

	return digests, nil
}

// isToken reports whether s is a valid HTTP header field name (RFC 9110 token).
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		if strings.IndexByte("!#$%&'*+-.^_`|~", c) < 0 {
			return false
		}
	}
	return true
}
