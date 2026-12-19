// Package hashedapikey is a minimal Traefik middleware that authenticates
// static API keys by comparing their SHA-256 hashes with a configured list.
// Plaintext keys are never accepted in the configuration.
package hashedapikey

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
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

	// maxKeyLength bounds the header value before it is hashed. Real keys are
	// short (32 characters by default); anything larger is rejected as abuse.
	maxKeyLength = 512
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
}

// CreateConfig returns the default configuration.
func CreateConfig() *Config {
	return &Config{
		HeaderName: defaultHeaderName,
	}
}

type hashedAPIKey struct {
	next            http.Handler
	headerName      string
	challengeHeader string
	digests         [][sha256.Size]byte
	debug           bool
	debugResponse   bool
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

	return &hashedAPIKey{
		next:            next,
		headerName:      headerName,
		challengeHeader: challengeHeader,
		digests:         digests,
		debug:           config.Debug,
		debugResponse:   config.DebugResponse,
	}, nil
}

// ServeHTTP authenticates the request and forwards it on success.
func (h *hashedAPIKey) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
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

	sum := sha256.Sum256([]byte(key))
	match := 0
	for _, digest := range h.digests {
		match |= subtle.ConstantTimeCompare(sum[:], digest[:])
	}

	if match != 1 {
		hash := hashPrefix + hex.EncodeToString(sum[:])
		if h.debug {
			// Use the package-level logger: Yaegi (the Traefik plugin
			// interpreter) cannot assign log.Default() to a *log.Logger field.
			log.Printf("WARN Unknown API key SHA256: %s", hex.EncodeToString(sum[:]))
		}
		if h.debugResponse {
			rw.Header().Set(responseHashHeader, hash)
		}
		unauthorized(rw)
		return
	}

	h.next.ServeHTTP(rw, req)
}

// unauthorized sends a generic 401 without revealing which check failed.
func unauthorized(rw http.ResponseWriter) {
	http.Error(rw, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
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
