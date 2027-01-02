// Package bundle encrypts the portable colab-tunnel configuration bundle with
// a passphrase (PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305).
package bundle

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// BundleVersion is the only supported payload/envelope version.
	BundleVersion = 1
	// DefaultIterations is the PBKDF2 work factor used for new bundles.
	DefaultIterations = 600000
	// BundleAAD is the authenticated additional data bound to every bundle.
	BundleAAD = "colab-tunnel-bundle-v1"
	// DefaultDeviceControlPort is the reverse SSH loopback port used for the
	// device control HTTP server when Payload.DeviceControlPort is 0 (the
	// backward-compatible default for existing bundles).
	DefaultDeviceControlPort = 49380
	// DefaultReconnectGraceSeconds is the default active reconnect grace period
	// when Payload.ReconnectGraceSeconds is omitted (nil) in legacy bundles.
	DefaultReconnectGraceSeconds = 120

	minIterations = 100000
	maxIterations = 2_000_000
	saltSize      = 16
	nonceSize     = 12
	keySize       = 32

	kdfName    = "pbkdf2-hmac-sha256"
	cipherName = "chacha20-poly1305"
)

// ForwardRule describes one local-to-remote TCP forwarding rule.
type ForwardRule struct {
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	LocalPort  int    `json:"local_port"`
	RemoteHost string `json:"remote_host"`
	RemotePort int    `json:"remote_port"`
}

// OAuthConfig holds the OAuth refresh credentials for the Colab API.
type OAuthConfig struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
	TokenURI     string `json:"token_uri"`
}

// R2CryptConfig mirrors r2crypt.Config inside the encrypted bundle.
type R2CryptConfig struct {
	Endpoint           string `json:"endpoint"`
	Bucket             string `json:"bucket"`
	BucketPrefix       string `json:"bucket_prefix,omitempty"`
	Prefix             string `json:"prefix"`
	AccessKeyID        string `json:"access_key_id"`
	SecretAccessKey    string `json:"secret_access_key"`
	CryptPassword      string `json:"crypt_password"`
	CryptPassword2     string `json:"crypt_password2,omitempty"`
	PasswordIsObscured bool   `json:"password_is_obscured"`
	FilenameEncryption string `json:"filename_encryption"`
}

// Payload is the plaintext configuration carried inside a bundle.
type Payload struct {
	Version               int           `json:"version"`
	SessionName           string        `json:"session_name"`
	SSHPrivateKeyPEM      string        `json:"ssh_private_key_pem"`
	SSHPublicKey          string        `json:"ssh_public_key"`
	OAuth                 OAuthConfig   `json:"oauth"`
	R2Crypt               R2CryptConfig `json:"r2crypt"`
	Forwards              []ForwardRule `json:"forwards"`
	ReverseSocksPort      int           `json:"reverse_socks_port"`
	DeviceControlPort     int           `json:"device_control_port,omitempty"`
	IdleTimeoutSeconds    int           `json:"idle_timeout_seconds"`
	ReconnectGraceSeconds *int          `json:"reconnect_grace_seconds,omitempty"`
}

// EffectiveReconnectGraceSeconds returns the configured reconnect grace period
// in seconds, defaulting to DefaultReconnectGraceSeconds (120) when omitted
// (nil) in legacy bundles. An explicit 0 disables the reconnect grace period.
func (p *Payload) EffectiveReconnectGraceSeconds() int {
	if p == nil || p.ReconnectGraceSeconds == nil {
		return DefaultReconnectGraceSeconds
	}
	if *p.ReconnectGraceSeconds < 0 {
		return 0
	}
	return *p.ReconnectGraceSeconds
}

// Envelope is the JSON representation of an encrypted bundle.
type Envelope struct {
	Version       int    `json:"version"`
	KDF           string `json:"kdf"`
	Iterations    int    `json:"iterations"`
	Cipher        string `json:"cipher"`
	AAD           string `json:"aad"`
	SaltB64       string `json:"salt_b64"`
	NonceB64      string `json:"nonce_b64"`
	CiphertextB64 string `json:"ciphertext_b64"`
}

func validPort(port int) bool {
	return port >= 1 && port <= 65535
}

// Validate checks the payload invariants required before processing a bundle.
func (p *Payload) Validate() error {
	if p == nil {
		return errors.New("bundle: nil payload")
	}
	if p.Version != BundleVersion {
		return fmt.Errorf("bundle: unsupported version %d", p.Version)
	}
	if strings.TrimSpace(p.SessionName) == "" {
		return errors.New("bundle: session_name is required")
	}
	if strings.TrimSpace(p.SSHPrivateKeyPEM) == "" {
		return errors.New("bundle: ssh_private_key_pem is required")
	}
	if strings.TrimSpace(p.SSHPublicKey) == "" {
		return errors.New("bundle: ssh_public_key is required")
	}
	if strings.TrimSpace(p.OAuth.ClientID) == "" {
		return errors.New("bundle: oauth.client_id is required")
	}
	if strings.TrimSpace(p.OAuth.RefreshToken) == "" {
		return errors.New("bundle: oauth.refresh_token is required")
	}
	if strings.TrimSpace(p.R2Crypt.Endpoint) == "" {
		return errors.New("bundle: r2crypt.endpoint is required")
	}
	if strings.TrimSpace(p.R2Crypt.Bucket) == "" {
		return errors.New("bundle: r2crypt.bucket is required")
	}
	if strings.TrimSpace(p.R2Crypt.AccessKeyID) == "" {
		return errors.New("bundle: r2crypt.access_key_id is required")
	}
	if strings.TrimSpace(p.R2Crypt.SecretAccessKey) == "" {
		return errors.New("bundle: r2crypt.secret_access_key is required")
	}
	if strings.TrimSpace(p.R2Crypt.CryptPassword) == "" {
		return errors.New("bundle: r2crypt.crypt_password is required")
	}
	switch p.R2Crypt.FilenameEncryption {
	case "", "standard", "off":
	default:
		return fmt.Errorf("bundle: unsupported r2crypt.filename_encryption %q", p.R2Crypt.FilenameEncryption)
	}

	seenLocalPorts := make(map[int]bool, len(p.Forwards))
	for i, rule := range p.Forwards {
		if !validPort(rule.LocalPort) {
			return fmt.Errorf("bundle: forwards[%d].local_port must be in 1..65535, got %d", i, rule.LocalPort)
		}
		if !validPort(rule.RemotePort) {
			return fmt.Errorf("bundle: forwards[%d].remote_port must be in 1..65535, got %d", i, rule.RemotePort)
		}
		if rule.Enabled {
			if seenLocalPorts[rule.LocalPort] {
				return fmt.Errorf("bundle: duplicate enabled forward local_port %d", rule.LocalPort)
			}
			seenLocalPorts[rule.LocalPort] = true
		}
	}
	if p.ReverseSocksPort < 0 || p.ReverseSocksPort > 65535 {
		return fmt.Errorf("bundle: reverse_socks_port must be in 0..65535, got %d", p.ReverseSocksPort)
	}
	if p.DeviceControlPort < 0 || p.DeviceControlPort > 65535 {
		return fmt.Errorf("bundle: device_control_port must be in 0..65535, got %d", p.DeviceControlPort)
	}
	if p.IdleTimeoutSeconds < 0 {
		return fmt.Errorf("bundle: idle_timeout_seconds must be >= 0, got %d", p.IdleTimeoutSeconds)
	}
	if p.ReconnectGraceSeconds != nil && *p.ReconnectGraceSeconds < 0 {
		return fmt.Errorf("bundle: reconnect_grace_seconds must be >= 0, got %d", *p.ReconnectGraceSeconds)
	}
	return nil
}

// Encrypt validates payload and seals it into a JSON Envelope using
// PBKDF2-HMAC-SHA256 and ChaCha20-Poly1305.
func Encrypt(payload *Payload, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("bundle: passphrase must not be empty")
	}
	if err := payload.Validate(); err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("bundle: marshal payload: %w", err)
	}
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("bundle: generate salt: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("bundle: generate nonce: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, DefaultIterations, keySize)
	if err != nil {
		return nil, fmt.Errorf("bundle: derive key: %w", err)
	}
	defer clear(key)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("bundle: init cipher: %w", err)
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, []byte(BundleAAD))

	env := Envelope{
		Version:       BundleVersion,
		KDF:           kdfName,
		Iterations:    DefaultIterations,
		Cipher:        cipherName,
		AAD:           BundleAAD,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
	}
	return json.Marshal(env)
}

// Decrypt parses, verifies, and opens a bundle, then validates its Payload.
func Decrypt(bundleBytes []byte, passphrase string) (*Payload, error) {
	if passphrase == "" {
		return nil, errors.New("bundle: passphrase must not be empty")
	}
	var env Envelope
	if err := json.Unmarshal(bundleBytes, &env); err != nil {
		return nil, fmt.Errorf("bundle: parse envelope: %w", err)
	}
	if env.Version != BundleVersion {
		return nil, fmt.Errorf("bundle: unsupported envelope version %d", env.Version)
	}
	if env.KDF != kdfName {
		return nil, fmt.Errorf("bundle: unsupported kdf %q", env.KDF)
	}
	if env.Cipher != cipherName {
		return nil, fmt.Errorf("bundle: unsupported cipher %q", env.Cipher)
	}
	if env.AAD != BundleAAD {
		return nil, fmt.Errorf("bundle: unsupported aad %q", env.AAD)
	}
	if env.Iterations < minIterations {
		return nil, fmt.Errorf("bundle: iterations %d below minimum %d", env.Iterations, minIterations)
	}
	if env.Iterations > maxIterations {
		return nil, fmt.Errorf("bundle: iterations %d exceeds maximum %d", env.Iterations, maxIterations)
	}
	salt, err := base64.StdEncoding.DecodeString(env.SaltB64)
	if err != nil {
		return nil, fmt.Errorf("bundle: decode salt: %w", err)
	}
	if len(salt) != saltSize {
		return nil, fmt.Errorf("bundle: invalid salt length %d", len(salt))
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil {
		return nil, fmt.Errorf("bundle: decode nonce: %w", err)
	}
	if len(nonce) != nonceSize {
		return nil, fmt.Errorf("bundle: invalid nonce length %d", len(nonce))
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil {
		return nil, fmt.Errorf("bundle: decode ciphertext: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, env.Iterations, keySize)
	if err != nil {
		return nil, fmt.Errorf("bundle: derive key: %w", err)
	}
	defer clear(key)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("bundle: init cipher: %w", err)
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(BundleAAD))
	if err != nil {
		return nil, errors.New("bundle: decryption failed (wrong passphrase or tampered bundle)")
	}
	var payload Payload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("bundle: parse payload: %w", err)
	}
	if err := payload.Validate(); err != nil {
		return nil, err
	}
	return &payload, nil
}
