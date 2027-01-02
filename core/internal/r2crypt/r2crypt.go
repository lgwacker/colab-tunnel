// Package r2crypt implements the subset of rclone's crypt remote used by
// colab-tunnel to read encrypted control-plane objects from Cloudflare R2.
package r2crypt

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/rfjakob/eme"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/scrypt"
)

// ErrNotFound is returned when an object or control-plane entry is absent.
var ErrNotFound = errors.New("r2crypt: object not found")

// obscuredKey is rclone's fixed AES-256-CTR key used by `rclone obscure`.
var obscuredKey = []byte{
	0x9c, 0x93, 0x5b, 0x48, 0x73, 0x0a, 0x55, 0x4d,
	0x6b, 0xfd, 0x7c, 0x63, 0xc8, 0x86, 0xa9, 0x2b,
	0xd3, 0x90, 0x19, 0x8e, 0xb8, 0x12, 0x8a, 0xfb,
	0xf4, 0xde, 0x16, 0x2b, 0x8b, 0x95, 0xf6, 0x38,
}

// defaultSalt is the salt rclone uses when no salt (password2) is configured.
var defaultSalt = []byte{
	0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08,
	0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1,
}

const (
	fileNameBlockSize = aes.BlockSize
	maxNameCipherSize = 16 * 8 * fileNameBlockSize // EME supports up to 128 blocks (2048 bytes)

	fileMagic      = "RCLONE\x00\x00"
	fileMagicSize  = 8
	fileNonceSize  = 24
	fileHeaderSize = fileMagicSize + fileNonceSize
	blockDataSize  = 64 * 1024
	blockOverhead  = secretbox.Overhead
	blockSize      = blockDataSize + blockOverhead

	emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	sigV4Region        = "auto"
	sigV4Service       = "s3"

	maxGetFileBytes   = 4 << 20
	maxErrorBodyBytes = 64 << 10
)

var base32NameEncoding = base32.HexEncoding.WithPadding(base32.NoPadding)

// Config describes an encrypted R2 (S3-compatible) remote. The fields mirror
// rclone crypt + S3 remote configuration.
type Config struct {
	Endpoint           string `json:"endpoint"`
	Bucket             string `json:"bucket"`
	BucketPrefix       string `json:"bucket_prefix,omitempty"`
	Prefix             string `json:"prefix"`
	AccessKeyID        string `json:"access_key_id"`
	SecretAccessKey    string `json:"secret_access_key"`
	CryptPassword      string `json:"crypt_password"`
	CryptPassword2     string `json:"crypt_password2,omitempty"`
	PasswordIsObscured bool   `json:"password_is_obscured"`
	FilenameEncryption string `json:"filename_encryption"` // "standard" (default when empty) or "off"
}

// ControlState is one session's entry in control.json.
type ControlState struct {
	Status string `json:"status"`
	TS     int64  `json:"ts"`
}

// LeaseState is one session's entry in lease.json.
type LeaseState struct {
	Owner     string  `json:"owner"`
	RunID     string  `json:"run_id"`
	Op        string  `json:"op"`
	ExpiresTS float64 `json:"expires_ts"`
}

// SessionEntry is one session's entry in sessions.json. Raw retains any
// additional fields written by google-colab-cli.
type SessionEntry struct {
	Name         string         `json:"name"`
	Token        string         `json:"token"`
	URL          string         `json:"url"`
	Endpoint     string         `json:"endpoint"`
	Variant      string         `json:"variant"`
	Accelerator  string         `json:"accelerator"`
	MachineShape string         `json:"machine_shape"`
	KernelID     string         `json:"kernel_id,omitempty"`
	SessionID    string         `json:"session_id,omitempty"`
	Raw          map[string]any `json:"-"`
}

// Deobscure reverses rclone's `rclone obscure` encoding (AES-256-CTR with a
// fixed key, 16-byte IV prefix, raw URL-safe base64).
func Deobscure(obscured string) (string, error) {
	ciphertext, err := base64.RawURLEncoding.DecodeString(obscured)
	if err != nil {
		return "", fmt.Errorf("r2crypt: deobscure base64 decode: %w", err)
	}
	if len(ciphertext) < aes.BlockSize {
		return "", errors.New("r2crypt: obscured value too short")
	}
	iv := ciphertext[:aes.BlockSize]
	body := ciphertext[aes.BlockSize:]
	block, err := aes.NewCipher(obscuredKey)
	if err != nil {
		return "", fmt.Errorf("r2crypt: deobscure cipher: %w", err)
	}
	stream := cipher.NewCTR(block, iv)
	plain := make([]byte, len(body))
	stream.XORKeyStream(plain, body)
	return string(plain), nil
}

// Obscure applies rclone's `rclone obscure` encoding to plain.
func Obscure(plain string) (string, error) {
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", fmt.Errorf("r2crypt: obscure IV generation: %w", err)
	}
	block, err := aes.NewCipher(obscuredKey)
	if err != nil {
		return "", fmt.Errorf("r2crypt: obscure cipher: %w", err)
	}
	out := make([]byte, aes.BlockSize+len(plain))
	copy(out, iv)
	stream := cipher.NewCTR(block, iv)
	stream.XORKeyStream(out[aes.BlockSize:], []byte(plain))
	return base64.RawURLEncoding.EncodeToString(out), nil
}

// Cipher implements rclone crypt filename and data encryption.
type Cipher struct {
	dataKey   [32]byte
	nameKey   [32]byte
	nameTweak [16]byte
	nameBlock cipher.Block
	mode      string // "standard" or "off"
}

// NewCipher derives keys and builds a Cipher. Filename encryption mode "" or
// "standard" selects rclone standard filename encryption; "off" leaves names
// untouched.
func NewCipher(password, password2 string, passwordIsObscured bool, filenameEncryption string) (*Cipher, error) {
	mode := strings.ToLower(strings.TrimSpace(filenameEncryption))
	if mode == "" {
		mode = "standard"
	}
	switch mode {
	case "standard", "off":
	default:
		return nil, fmt.Errorf("r2crypt: unsupported filename encryption %q", filenameEncryption)
	}

	if passwordIsObscured {
		var err error
		password, err = Deobscure(password)
		if err != nil {
			return nil, fmt.Errorf("r2crypt: deobscure crypt password: %w", err)
		}
		if password2 != "" {
			password2, err = Deobscure(password2)
			if err != nil {
				return nil, fmt.Errorf("r2crypt: deobscure crypt password2: %w", err)
			}
		}
	}

	const keySize = 32 + 32 + 16
	var key []byte
	if password == "" {
		key = make([]byte, keySize)
	} else {
		salt := defaultSalt
		if password2 != "" {
			salt = []byte(password2)
		}
		var err error
		key, err = scrypt.Key([]byte(password), salt, 16384, 8, 1, keySize)
		if err != nil {
			return nil, fmt.Errorf("r2crypt: derive key: %w", err)
		}
	}

	c := &Cipher{mode: mode}
	copy(c.dataKey[:], key[0:32])
	copy(c.nameKey[:], key[32:64])
	copy(c.nameTweak[:], key[64:80])
	defer clear(key)
	block, err := aes.NewCipher(c.nameKey[:])
	if err != nil {
		return nil, fmt.Errorf("r2crypt: name cipher: %w", err)
	}
	c.nameBlock = block
	return c, nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - len(data)%blockSize
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func pkcs7UnpadStrict(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("r2crypt: invalid padded length")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return nil, errors.New("r2crypt: invalid PKCS#7 padding length")
	}
	for i := len(data) - pad; i < len(data); i++ {
		if data[i] != byte(pad) {
			return nil, errors.New("r2crypt: inconsistent PKCS#7 padding")
		}
	}
	return data[:len(data)-pad], nil
}

func (c *Cipher) encryptSegment(segment string) (string, error) {
	if segment == "" {
		return "", nil
	}
	padded := pkcs7Pad([]byte(segment), fileNameBlockSize)
	if len(padded) > maxNameCipherSize {
		return "", fmt.Errorf("r2crypt: filename segment too long (%d bytes)", len(segment))
	}
	encrypted := eme.Transform(c.nameBlock, c.nameTweak[:], padded, eme.DirectionEncrypt)
	return strings.ToLower(base32NameEncoding.EncodeToString(encrypted)), nil
}

func (c *Cipher) decryptSegment(segment string) (string, error) {
	if segment == "" {
		return "", nil
	}
	if strings.Contains(segment, "=") {
		return "", errors.New("r2crypt: bad base32 filename encoding (padding present)")
	}
	raw, err := base32NameEncoding.DecodeString(strings.ToUpper(segment))
	if err != nil {
		return "", fmt.Errorf("r2crypt: bad base32 filename encoding: %w", err)
	}
	if len(raw) == 0 {
		return "", errors.New("r2crypt: empty encrypted filename segment")
	}
	if len(raw)%fileNameBlockSize != 0 {
		return "", errors.New("r2crypt: encrypted filename not a multiple of block size")
	}
	if len(raw) > maxNameCipherSize {
		return "", errors.New("r2crypt: encrypted filename segment too long")
	}
	decrypted := eme.Transform(c.nameBlock, c.nameTweak[:], raw, eme.DirectionDecrypt)
	plain, err := pkcs7UnpadStrict(decrypted, fileNameBlockSize)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// EncryptFileName encrypts each non-empty path segment of relPath (or returns
// relPath unchanged when filename encryption is off).
func (c *Cipher) EncryptFileName(relPath string) (string, error) {
	if c.mode == "off" {
		return relPath, nil
	}
	segments := strings.Split(relPath, "/")
	for i, segment := range segments {
		if segment == "" {
			continue
		}
		enc, err := c.encryptSegment(segment)
		if err != nil {
			return "", err
		}
		segments[i] = enc
	}
	return strings.Join(segments, "/"), nil
}

// DecryptFileName decrypts each non-empty path segment of encPath (or returns
// it unchanged when filename encryption is off).
func (c *Cipher) DecryptFileName(encPath string) (string, error) {
	if c.mode == "off" {
		return encPath, nil
	}
	segments := strings.Split(encPath, "/")
	for i, segment := range segments {
		if segment == "" {
			continue
		}
		plain, err := c.decryptSegment(segment)
		if err != nil {
			return "", err
		}
		segments[i] = plain
	}
	return strings.Join(segments, "/"), nil
}

func incrementNonce(nonce *[fileNonceSize]byte) {
	for i := 0; i < len(nonce); i++ {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}

// EncryptData encrypts plain using rclone crypt file format: an 8-byte magic,
// a 24-byte initial nonce, and 64 KiB secretbox-sealed blocks.
func (c *Cipher) EncryptData(plain []byte) ([]byte, error) {
	var nonce [fileNonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("r2crypt: generate nonce: %w", err)
	}
	return c.EncryptDataWithNonce(plain, nonce)
}

// EncryptDataWithNonce is EncryptData with a caller-supplied initial nonce.
func (c *Cipher) EncryptDataWithNonce(plain []byte, initialNonce [24]byte) ([]byte, error) {
	// Pre-size to avoid reallocations while still returning an independent slice.
	blocks := (len(plain) + blockDataSize - 1) / blockDataSize
	capacity := fileHeaderSize + len(plain) + blocks*blockOverhead
	out := make([]byte, fileHeaderSize, capacity)
	copy(out[:fileMagicSize], fileMagic)
	copy(out[fileMagicSize:fileHeaderSize], initialNonce[:])

	nonce := initialNonce
	for offset := 0; offset < len(plain); offset += blockDataSize {
		end := offset + blockDataSize
		if end > len(plain) {
			end = len(plain)
		}
		out = secretbox.Seal(out, plain[offset:end], &nonce, &c.dataKey)
		incrementNonce(&nonce)
	}
	return out, nil
}

// DecryptData authenticates and decrypts rclone crypt file format data.
func (c *Cipher) DecryptData(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < fileHeaderSize {
		return nil, errors.New("r2crypt: encrypted data too short")
	}
	if !bytes.Equal(ciphertext[:fileMagicSize], []byte(fileMagic)) {
		return nil, errors.New("r2crypt: bad file magic")
	}
	var nonce [fileNonceSize]byte
	copy(nonce[:], ciphertext[fileMagicSize:fileHeaderSize])

	body := ciphertext[fileHeaderSize:]
	if len(body) == 0 {
		return []byte{}, nil
	}
	if len(body) < blockOverhead {
		return nil, errors.New("r2crypt: truncated encrypted block")
	}

	plain := make([]byte, 0, len(body))
	for len(body) > 0 {
		chunkLen := blockSize
		if chunkLen > len(body) {
			chunkLen = len(body)
		}
		chunk := body[:chunkLen]
		if len(chunk) < blockOverhead {
			return nil, errors.New("r2crypt: truncated encrypted block")
		}
		var ok bool
		plain, ok = secretbox.Open(plain, chunk, &nonce, &c.dataKey)
		if !ok {
			return nil, errors.New("r2crypt: failed to authenticate encrypted block")
		}
		body = body[chunkLen:]
		incrementNonce(&nonce)
	}
	return plain, nil
}

// Client reads encrypted control-plane objects from an S3-compatible R2
// endpoint using AWS Signature Version 4.
type Client struct {
	cfg        Config
	cipher     *Cipher
	httpClient *http.Client
	endpoint   *url.URL
	basePath   string // decoded endpoint base path without trailing slash
	now        func() time.Time
}

// NewClient validates configuration, normalizes Endpoint (defaulting to
// https:// when no scheme is present), and builds a client.
func NewClient(cfg Config, httpClient *http.Client) (*Client, error) {
	ep := strings.TrimSpace(cfg.Endpoint)
	if ep == "" {
		return nil, errors.New("r2crypt: endpoint is required")
	}
	if !strings.Contains(ep, "://") {
		ep = "https://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return nil, fmt.Errorf("r2crypt: parse endpoint: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("r2crypt: unsupported endpoint scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("r2crypt: endpoint host is required")
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		loopback := strings.EqualFold(host, "localhost")
		if !loopback {
			if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
				loopback = true
			}
		}
		if !loopback {
			return nil, fmt.Errorf("r2crypt: insecure http endpoint %q is only allowed for loopback hosts; use https://", u.Host)
		}
	}
	u.RawQuery = ""
	u.Fragment = ""
	cfg.Endpoint = strings.TrimRight(ep, "/")
	basePath := strings.TrimRight(u.Path, "/")

	ciph, err := NewCipher(cfg.CryptPassword, cfg.CryptPassword2, cfg.PasswordIsObscured, cfg.FilenameEncryption)
	if err != nil {
		return nil, err
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &Client{
		cfg:        cfg,
		cipher:     ciph,
		httpClient: httpClient,
		endpoint:   u,
		basePath:   basePath,
		now:        time.Now,
	}, nil
}

// awsURIEncode implements RFC 3986 percent-encoding as required by AWS SigV4
// (unreserved characters are left intact; '/' is preserved when encodeSlash is
// false).
func awsURIEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z',
			c >= 'a' && c <= 'z',
			c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			const hexDigits = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// signRequestV4 signs req in place for S3 with AWS Signature Version 4.
func signRequestV4(req *http.Request, accessKeyID, secretAccessKey, region, service, payloadHash string, t time.Time) {
	t = t.UTC()
	amzDate := t.Format("20060102T150405Z")
	dateStamp := t.Format("20060102")

	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("X-Amz-Date", amzDate)

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := req.URL.RawQuery

	canonicalHeaders := "host:" + host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"

	canonicalRequest := req.Method + "\n" +
		canonicalURI + "\n" +
		canonicalQuery + "\n" +
		canonicalHeaders + "\n" +
		signedHeaders + "\n" +
		payloadHash

	scope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" +
		amzDate + "\n" +
		scope + "\n" +
		sha256Hex([]byte(canonicalRequest))

	kDate := hmacSHA256([]byte("AWS4"+secretAccessKey), []byte(dateStamp))
	defer clear(kDate)
	kRegion := hmacSHA256(kDate, []byte(region))
	defer clear(kRegion)
	kService := hmacSHA256(kRegion, []byte(service))
	defer clear(kService)
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	defer clear(kSigning)
	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKeyID, scope, signedHeaders, signature,
	))
}

func (cl *Client) objectKey(name string) (rel, encrypted, fullKey, canonicalURI, decodedPath string, err error) {
	rel = path.Join(cl.cfg.Prefix, name)
	encrypted, err = cl.cipher.EncryptFileName(rel)
	if err != nil {
		return "", "", "", "", "", err
	}
	fullKey = strings.TrimLeft(encrypted, "/")
	if bp := strings.Trim(cl.cfg.BucketPrefix, "/"); bp != "" {
		fullKey = bp + "/" + fullKey
	}
	canonicalURI = awsURIEncode(cl.basePath, false) + "/" +
		awsURIEncode(cl.cfg.Bucket, true) + "/" +
		awsURIEncode(fullKey, false)
	decodedPath = cl.basePath + "/" + cl.cfg.Bucket + "/" + fullKey
	return rel, encrypted, fullKey, canonicalURI, decodedPath, nil
}

// GetFile fetches, decrypts, and returns the named control-plane object.
// HTTP 404 is reported as ErrNotFound.
func (cl *Client) GetFile(ctx context.Context, name string) ([]byte, error) {
	_, _, _, canonicalURI, decodedPath, err := cl.objectKey(name)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cl.cfg.Endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("r2crypt: build request: %w", err)
	}
	req.URL.Path = decodedPath
	req.URL.RawPath = canonicalURI
	// Populate Host and ensure the escaped path is accepted by net/url.
	req.Host = cl.endpoint.Host
	signRequestV4(req, cl.cfg.AccessKeyID, cl.cfg.SecretAccessKey, sigV4Region, sigV4Service, emptyPayloadSHA256, cl.now())

	resp, err := cl.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("r2crypt: get %q: %w", name, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		if len(body) > 4096 {
			body = body[:4096]
		}
		return nil, fmt.Errorf("r2crypt: get %q: unexpected HTTP status %s: %s", name, resp.Status, strings.TrimSpace(string(body)))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGetFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("r2crypt: read %q: %w", name, err)
	}
	if len(body) > maxGetFileBytes {
		return nil, fmt.Errorf("r2crypt: get %q: response exceeds maximum size of %d bytes", name, maxGetFileBytes)
	}
	plain, err := cl.cipher.DecryptData(body)
	if err != nil {
		return nil, fmt.Errorf("r2crypt: decrypt %q: %w", name, err)
	}
	return plain, nil
}

func (cl *Client) getJSONObject(ctx context.Context, fileName string) (map[string]json.RawMessage, error) {
	data, err := cl.GetFile(ctx, fileName)
	if err != nil {
		return nil, err
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("r2crypt: parse %s: %w", fileName, err)
	}
	return entries, nil
}

// GetSession reads sessions.json and returns the named SessionEntry together
// with its raw JSON object. Missing file or session key yields ErrNotFound.
func (cl *Client) GetSession(ctx context.Context, sessionName string) (*SessionEntry, map[string]any, error) {
	entries, err := cl.getJSONObject(ctx, "sessions.json")
	if err != nil {
		return nil, nil, err
	}
	rawEntry, ok := entries[sessionName]
	if !ok {
		return nil, nil, ErrNotFound
	}
	var raw map[string]any
	if err := json.Unmarshal(rawEntry, &raw); err != nil {
		return nil, nil, fmt.Errorf("r2crypt: session %q: %w", sessionName, err)
	}
	if raw == nil {
		return nil, nil, fmt.Errorf("r2crypt: session %q is not an object", sessionName)
	}
	var entry SessionEntry
	if err := json.Unmarshal(rawEntry, &entry); err != nil {
		return nil, nil, fmt.Errorf("r2crypt: session %q: %w", sessionName, err)
	}
	entry.Raw = raw
	return &entry, raw, nil
}

// GetControlState reads control.json for sessionName. Missing file or key
// yields nil, ErrNotFound.
func (cl *Client) GetControlState(ctx context.Context, sessionName string) (*ControlState, error) {
	entries, err := cl.getJSONObject(ctx, "control.json")
	if err != nil {
		return nil, err
	}
	rawEntry, ok := entries[sessionName]
	if !ok {
		return nil, ErrNotFound
	}
	var state ControlState
	if err := json.Unmarshal(rawEntry, &state); err != nil {
		return nil, fmt.Errorf("r2crypt: control state %q: %w", sessionName, err)
	}
	return &state, nil
}

// GetLease reads lease.json for sessionName. Missing file or key yields nil,
// ErrNotFound.
func (cl *Client) GetLease(ctx context.Context, sessionName string) (*LeaseState, error) {
	entries, err := cl.getJSONObject(ctx, "lease.json")
	if err != nil {
		return nil, err
	}
	rawEntry, ok := entries[sessionName]
	if !ok {
		return nil, ErrNotFound
	}
	var lease LeaseState
	if err := json.Unmarshal(rawEntry, &lease); err != nil {
		return nil, fmt.Errorf("r2crypt: lease state %q: %w", sessionName, err)
	}
	return &lease, nil
}

// ReadQuotas reads quotas.json from the encrypted control plane and returns
// its raw decrypted payload after validating that it is a JSON object. A
// missing object is reported as ErrNotFound.
func (cl *Client) ReadQuotas(ctx context.Context) ([]byte, error) {
	data, err := cl.GetFile(ctx, "quotas.json")
	if err != nil {
		return nil, err
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("r2crypt: parse quotas.json: %w", err)
	}
	if obj == nil {
		return nil, errors.New("r2crypt: quotas.json must be a JSON object")
	}
	return data, nil
}
