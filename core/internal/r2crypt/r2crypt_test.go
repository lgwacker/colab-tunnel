package r2crypt

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rfjakob/eme"
	"golang.org/x/crypto/nacl/secretbox"
)

func TestDeobscureKnownVectors(t *testing.T) {
	// Vectors from rclone's fs/config/obscure tests.
	vectors := []struct {
		obscured string
		want     string
	}{
		{"YWFhYWFhYWFhYWFhYWFhYQ", ""},
		{"YWFhYWFhYWFhYWFhYWFhYXMaGgIlEQ", "potato"},
		{"YmJiYmJiYmJiYmJiYmJiYp3gcEWbAw", "potato"},
	}
	for _, tc := range vectors {
		got, err := Deobscure(tc.obscured)
		if err != nil {
			t.Fatalf("Deobscure(%q) error: %v", tc.obscured, err)
		}
		if got != tc.want {
			t.Fatalf("Deobscure(%q) = %q, want %q", tc.obscured, got, tc.want)
		}
	}
}

func TestObscureRoundTrip(t *testing.T) {
	inputs := []string{"", "potato", "r2-secret-with-symbols !@#/+= ção"}
	for _, plain := range inputs {
		obscured, err := Obscure(plain)
		if err != nil {
			t.Fatalf("Obscure(%q) error: %v", plain, err)
		}
		if strings.Contains(obscured, "=") {
			t.Fatalf("Obscure(%q) = %q contains base64 padding", plain, obscured)
		}
		if plain != "" && obscured == plain {
			t.Fatalf("Obscure(%q) returned plaintext", plain)
		}
		raw, err := base64.RawURLEncoding.DecodeString(obscured)
		if err != nil {
			t.Fatalf("obscured %q is not raw URL base64: %v", obscured, err)
		}
		if len(raw) != 16+len(plain) {
			t.Fatalf("obscured %q decoded len = %d, want %d", obscured, len(raw), 16+len(plain))
		}
		got, err := Deobscure(obscured)
		if err != nil {
			t.Fatalf("Deobscure(Obscure(%q)) error: %v", plain, err)
		}
		if got != plain {
			t.Fatalf("Deobscure(Obscure(%q)) = %q", plain, got)
		}
	}
	// A fresh random IV must be used each time.
	a, err := Obscure("potato")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Obscure("potato")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatalf("two Obscure calls returned identical output %q", a)
	}
}

func TestDeobscureErrors(t *testing.T) {
	for _, bad := range []string{"", "aGVsbG8", "not!base64", "%%%%"} {
		if got, err := Deobscure(bad); err == nil {
			t.Fatalf("Deobscure(%q) = %q, want error", bad, got)
		}
	}
}

func TestNewCipherModesAndKeys(t *testing.T) {
	for _, bad := range []string{"obfuscate", "base64", "weird"} {
		if _, err := NewCipher("pw", "", false, bad); err == nil {
			t.Fatalf("NewCipher accepted unsupported filename encryption %q", bad)
		}
	}

	defaultMode, err := NewCipher("pw", "", false, "")
	if err != nil {
		t.Fatal(err)
	}
	standardMode, err := NewCipher("pw", "", false, "standard")
	if err != nil {
		t.Fatal(err)
	}
	encDefault, err := defaultMode.EncryptFileName("colab-control/sessions.json")
	if err != nil {
		t.Fatal(err)
	}
	encStandard, err := standardMode.EncryptFileName("colab-control/sessions.json")
	if err != nil {
		t.Fatal(err)
	}
	if encDefault != encStandard {
		t.Fatalf("empty filename mode differs from standard: %q vs %q", encDefault, encStandard)
	}

	// Obscured password decodes to the same key.
	obscuredPw, err := Obscure("pw")
	if err != nil {
		t.Fatal(err)
	}
	obscuredCipher, err := NewCipher(obscuredPw, "", true, "standard")
	if err != nil {
		t.Fatal(err)
	}
	encObscured, err := obscuredCipher.EncryptFileName("colab-control/sessions.json")
	if err != nil {
		t.Fatal(err)
	}
	if encObscured != encStandard {
		t.Fatalf("obscured password derived different filename key: %q vs %q", encObscured, encStandard)
	}
	if _, err := NewCipher("not!base64", "", true, "standard"); err == nil {
		t.Fatal("NewCipher accepted invalid obscured password")
	}

	// password2 changes the salt; obscured password2 is decoded too.
	salted, err := NewCipher("pw", "custom-salt", false, "standard")
	if err != nil {
		t.Fatal(err)
	}
	encSalted, err := salted.EncryptFileName("hello")
	if err != nil {
		t.Fatal(err)
	}
	encBase, err := standardMode.EncryptFileName("hello")
	if err != nil {
		t.Fatal(err)
	}
	if encSalted == encBase {
		t.Fatal("password2 did not change derived filename key")
	}
	obscuredSalt, err := Obscure("custom-salt")
	if err != nil {
		t.Fatal(err)
	}
	saltedObscured, err := NewCipher(obscuredPw, obscuredSalt, true, "standard")
	if err != nil {
		t.Fatal(err)
	}
	encSaltedObscured, err := saltedObscured.EncryptFileName("hello")
	if err != nil {
		t.Fatal(err)
	}
	if encSaltedObscured != encSalted {
		t.Fatalf("obscured password2 differs: %q vs %q", encSaltedObscured, encSalted)
	}
	if _, err := NewCipher("pw", "not!base64", true, "standard"); err == nil {
		t.Fatal("NewCipher accepted invalid obscured password2")
	}

	// Empty password uses the deterministic all-zero key.
	zeroCipher, err := NewCipher("", "", false, "standard")
	if err != nil {
		t.Fatal(err)
	}
	zeroEnc1, err := zeroCipher.EncryptFileName("sessions.json")
	if err != nil {
		t.Fatal(err)
	}
	zeroEnc2, err := zeroCipher.EncryptFileName("sessions.json")
	if err != nil {
		t.Fatal(err)
	}
	if zeroEnc1 != zeroEnc2 {
		t.Fatalf("empty-password cipher not deterministic: %q vs %q", zeroEnc1, zeroEnc2)
	}
	zeroDec, err := zeroCipher.DecryptFileName(zeroEnc1)
	if err != nil || zeroDec != "sessions.json" {
		t.Fatalf("empty-password roundtrip = %q, %v", zeroDec, err)
	}
}

var base32NamePattern = regexp.MustCompile(`^[0-9a-v]+$`)

func TestFilenameEncryptionRoundTrip(t *testing.T) {
	c, err := NewCipher("filename-secret", "", false, "standard")
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{
		"sessions.json",
		"colab-control/sessions.json",
		"a/b/c",
		"dir with space/arquivo-ç.txt",
		strings.Repeat("a", 16),
		strings.Repeat("b", 31),
		strings.Repeat("c", 32),
		strings.Repeat("d", 100),
		strings.Repeat("e", 2047),
		"a//b/",
		"",
	}
	for _, rel := range paths {
		enc, err := c.EncryptFileName(rel)
		if err != nil {
			t.Fatalf("EncryptFileName(%d-byte path) error: %v", len(rel), err)
		}
		dec, err := c.DecryptFileName(enc)
		if err != nil {
			t.Fatalf("DecryptFileName(%q) error: %v", enc, err)
		}
		if dec != rel {
			t.Fatalf("filename roundtrip = %q, want %q", dec, rel)
		}
		if rel == "" {
			continue
		}
		// Each non-empty encrypted segment is lowercase no-padding base32.
		plainSegs := strings.Split(rel, "/")
		encSegs := strings.Split(enc, "/")
		if len(plainSegs) != len(encSegs) {
			t.Fatalf("segment count changed for %q -> %q", rel, enc)
		}
		for i := range plainSegs {
			if plainSegs[i] == "" {
				if encSegs[i] != "" {
					t.Fatalf("empty segment changed for %q -> %q", rel, enc)
				}
				continue
			}
			if !base32NamePattern.MatchString(encSegs[i]) {
				t.Fatalf("segment %q is not lowercase no-padding base32hex", encSegs[i])
			}
			if encSegs[i] == plainSegs[i] {
				t.Fatalf("segment %q was left in plaintext", plainSegs[i])
			}
		}
	}
	enc, err := c.EncryptFileName("colab-control/sessions.json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(enc, "sessions") || strings.Contains(enc, "colab-control") {
		t.Fatalf("encrypted path leaked plaintext: %q", enc)
	}
	if _, err := c.EncryptFileName(strings.Repeat("x", 2048)); err == nil {
		t.Fatal("EncryptFileName accepted a segment that exceeds EME's 2048-byte limit")
	}
}

func TestFilenameEncryptionOff(t *testing.T) {
	c, err := NewCipher("pw", "", false, "off")
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"sessions.json", "colab-control/control.json", "a//b/", "", "ç dir/ arquivo"} {
		enc, err := c.EncryptFileName(rel)
		if err != nil {
			t.Fatalf("off EncryptFileName(%q): %v", rel, err)
		}
		if enc != rel {
			t.Fatalf("off EncryptFileName(%q) = %q", rel, enc)
		}
		dec, err := c.DecryptFileName(enc)
		if err != nil {
			t.Fatalf("off DecryptFileName(%q): %v", enc, err)
		}
		if dec != rel {
			t.Fatalf("off DecryptFileName(%q) = %q", enc, dec)
		}
	}
}

func encodeRawNameSegment(t *testing.T, c *Cipher, padded []byte) string {
	t.Helper()
	if len(padded) == 0 || len(padded)%fileNameBlockSize != 0 || len(padded) > maxNameCipherSize {
		t.Fatalf("test bug: bad padded segment length %d", len(padded))
	}
	enc := eme.Transform(c.nameBlock, c.nameTweak[:], padded, eme.DirectionEncrypt)
	return strings.ToLower(base32NameEncoding.EncodeToString(enc))
}

func TestFilenameDecryptRejectsInvalidPaddingAndEncodings(t *testing.T) {
	c, err := NewCipher("filename-secret", "", false, "standard")
	if err != nil {
		t.Fatal(err)
	}

	badPadZero := make([]byte, 16) // last byte 0
	badPadTooLong := make([]byte, 32)
	for i := range badPadTooLong {
		badPadTooLong[i] = 17
	}
	badPadInconsistent := make([]byte, 16)
	badPadInconsistent[15] = 3 // preceding bytes are zero, not 3

	tooLongRaw := make([]byte, maxNameCipherSize+16)
	tooShortRaw := []byte{1, 2, 3}

	cases := []struct {
		name string
		seg  string
	}{
		{"padding zero", encodeRawNameSegment(t, c, badPadZero)},
		{"padding too long", encodeRawNameSegment(t, c, badPadTooLong)},
		{"padding inconsistent", encodeRawNameSegment(t, c, badPadInconsistent)},
		{"base32 invalid char", "wxyz"},
		{"base32 padding present", strings.ToLower(base32NameEncoding.EncodeToString(badPadZero[:])) + "="},
		{"decoded not multiple of block", strings.ToLower(base32NameEncoding.EncodeToString(tooShortRaw))},
		{"decoded too long", strings.ToLower(base32NameEncoding.EncodeToString(tooLongRaw))},
		{"plaintext not base32", "sessions.json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := c.DecryptFileName(tc.seg); err == nil {
				t.Fatalf("DecryptFileName(%q) = %q, want error", tc.seg, got)
			}
			// A bad segment anywhere in the path must fail the whole path.
			if got, err := c.DecryptFileName("valid/" + tc.seg); err == nil {
				t.Fatalf("multi-segment DecryptFileName accepted %q -> %q", tc.seg, got)
			}
		})
	}
}

func makePattern(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*31 + i/251 + 7) & 0xff)
	}
	return out
}

func TestDataEncryptionRoundTrip(t *testing.T) {
	c, err := NewCipher("data-secret", "", false, "off")
	if err != nil {
		t.Fatal(err)
	}
	sizes := []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"small", []byte("hello r2crypt")},
		{"exact 64KiB", makePattern(blockDataSize)},
		{"64KiB plus one", makePattern(blockDataSize + 1)},
		{"multi block >130KiB", makePattern(130*1024 + 123)},
	}
	for _, tc := range sizes {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := c.EncryptData(tc.data)
			if err != nil {
				t.Fatalf("EncryptData: %v", err)
			}
			if len(enc) < fileHeaderSize {
				t.Fatalf("ciphertext shorter than header: %d", len(enc))
			}
			if string(enc[:fileMagicSize]) != fileMagic {
				t.Fatalf("bad magic prefix %q", enc[:fileMagicSize])
			}
			blocks := (len(tc.data) + blockDataSize - 1) / blockDataSize
			wantLen := fileHeaderSize + len(tc.data) + blocks*blockOverhead
			if len(enc) != wantLen {
				t.Fatalf("ciphertext length = %d, want %d", len(enc), wantLen)
			}
			if len(tc.data) == 0 && len(enc) != fileHeaderSize {
				t.Fatalf("empty plaintext encrypted to %d bytes, want %d", len(enc), fileHeaderSize)
			}
			dec, err := c.DecryptData(enc)
			if err != nil {
				t.Fatalf("DecryptData: %v", err)
			}
			if !bytes.Equal(dec, tc.data) {
				t.Fatalf("roundtrip mismatch for %s", tc.name)
			}

			enc2, err := c.EncryptData(tc.data)
			if err != nil {
				t.Fatalf("second EncryptData: %v", err)
			}
			if bytes.Equal(enc[fileMagicSize:fileHeaderSize], enc2[fileMagicSize:fileHeaderSize]) {
				t.Fatal("EncryptData reused the same random nonce")
			}
			if bytes.Equal(enc, enc2) {
				t.Fatal("EncryptData produced identical ciphertext on separate calls")
			}
		})
	}
}

func TestDecryptDataMultiBlockBufferReuse(t *testing.T) {
	c, err := NewCipher("multi-block-reuse-secret", "", false, "standard")
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 3*blockDataSize+12345)
	for i := range plain {
		plain[i] = byte((i*31 + i/251 + 7) % 256)
	}
	enc, err := c.EncryptData(plain)
	if err != nil {
		t.Fatalf("EncryptData: %v", err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		dec, err := c.DecryptData(enc)
		if err != nil {
			t.Fatalf("DecryptData attempt %d: %v", attempt, err)
		}
		if !bytes.Equal(dec, plain) {
			t.Fatalf("DecryptData attempt %d plaintext mismatch (len got=%d want=%d)", attempt, len(dec), len(plain))
		}
	}
}

func TestIncrementNonce(t *testing.T) {
	n := [fileNonceSize]byte{0xff, 0xff, 0xfe, 0x01}
	incrementNonce(&n)
	want := [fileNonceSize]byte{0x00, 0x00, 0xff, 0x01}
	if n != want {
		t.Fatalf("incrementNonce with carry = %x, want %x", n, want)
	}
	for i := range n {
		n[i] = 0xff
	}
	incrementNonce(&n)
	for i, b := range n {
		if b != 0 {
			t.Fatalf("incrementNonce all-ff byte %d = %#x, want 0", i, b)
		}
	}
}

func TestEncryptDataWithNonceRollover(t *testing.T) {
	c, err := NewCipher("nonce-secret", "", false, "off")
	if err != nil {
		t.Fatal(err)
	}
	init := [fileNonceSize]byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x05,
		0x11, 0x22, 0x33,
	}
	plain := makePattern(2*blockDataSize + 10) // three blocks
	enc, err := c.EncryptDataWithNonce(plain, init)
	if err != nil {
		t.Fatalf("EncryptDataWithNonce: %v", err)
	}
	if !bytes.Equal(enc[fileMagicSize:fileHeaderSize], init[:]) {
		t.Fatalf("header nonce = %x, want %x", enc[fileMagicSize:fileHeaderSize], init)
	}

	// Independently seal each block with the expected rolled-over nonces.
	var expected []byte
	expected = append(expected, []byte(fileMagic)...)
	expected = append(expected, init[:]...)
	nonce := init
	for off := 0; off < len(plain); off += blockDataSize {
		end := off + blockDataSize
		if end > len(plain) {
			end = len(plain)
		}
		expected = secretbox.Seal(expected, plain[off:end], &nonce, &c.dataKey)
		incrementNonce(&nonce)
	}
	if !bytes.Equal(enc, expected) {
		t.Fatal("EncryptDataWithNonce ciphertext does not match independently sealed blocks with rolled-over nonces")
	}
	// The low eight bytes wrapped on the first increment and carried into
	// byte 8, then advanced by three increments total.
	if nonce[0] != 0x02 || nonce[1] != 0 || nonce[7] != 0x00 || nonce[8] != 0x06 {
		t.Fatalf("rolled nonce = %x, want byte0=02 bytes1..7=00 byte8=06", nonce)
	}

	dec, err := c.DecryptData(enc)
	if err != nil {
		t.Fatalf("DecryptData: %v", err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatal("rollover decrypted plaintext mismatch")
	}

	encAgain, err := c.EncryptDataWithNonce(plain, init)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc, encAgain) {
		t.Fatal("EncryptDataWithNonce is not deterministic for a fixed nonce")
	}
}

func TestDecryptDataErrors(t *testing.T) {
	c, err := NewCipher("data-secret", "", false, "off")
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewCipher("other-secret", "", false, "off")
	if err != nil {
		t.Fatal(err)
	}
	smallPlain := []byte("small plaintext")
	smallEnc, err := c.EncryptData(smallPlain)
	if err != nil {
		t.Fatal(err)
	}
	multiPlain := makePattern(2*blockDataSize + 33)
	multiEnc, err := c.EncryptData(multiPlain)
	if err != nil {
		t.Fatal(err)
	}

	header := func(magic string, nonce [fileNonceSize]byte) []byte {
		out := make([]byte, fileHeaderSize)
		copy(out, magic)
		copy(out[fileMagicSize:], nonce[:])
		return out
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"shorter than header", smallEnc[:fileHeaderSize-1]},
		{"bad magic", func() []byte {
			b := append([]byte(nil), smallEnc...)
			b[0] ^= 0xff
			return b
		}()},
		{"body shorter than overhead", append(header(fileMagic, [fileNonceSize]byte{}), make([]byte, blockOverhead-1)...)},
		{"body exactly overhead garbage", append(header(fileMagic, [fileNonceSize]byte{}), make([]byte, blockOverhead)...)},
		{"corrupt small ciphertext", func() []byte {
			b := append([]byte(nil), smallEnc...)
			b[len(b)-1] ^= 0x01
			return b
		}()},
		{"corrupt first multi block", func() []byte {
			b := append([]byte(nil), multiEnc...)
			b[fileHeaderSize+10] ^= 0x01
			return b
		}()},
		{"corrupt third multi block", func() []byte {
			b := append([]byte(nil), multiEnc...)
			b[fileHeaderSize+2*blockSize+5] ^= 0x01
			return b
		}()},
		{"truncated small by one byte", append([]byte(nil), smallEnc[:len(smallEnc)-1]...)},
		{"truncated multi by one byte", append([]byte(nil), multiEnc[:len(multiEnc)-1]...)},
		{"trailing garbage byte after small", append(append([]byte(nil), smallEnc...), 0x42)},
		{"trailing garbage byte after exact block", func() []byte {
			exact, err := c.EncryptData(makePattern(blockDataSize))
			if err != nil {
				t.Fatal(err)
			}
			return append(exact, 0x42)
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := c.DecryptData(tc.data); err == nil {
				t.Fatalf("DecryptData(%s) = %d bytes, want error", tc.name, len(got))
			}
		})
	}

	if got, err := other.DecryptData(smallEnc); err == nil {
		t.Fatalf("DecryptData with wrong key = %q, want error", got)
	}

	// Header-only (32 bytes) is the valid representation of an empty file.
	emptyEnc, err := c.EncryptData([]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if len(emptyEnc) != fileHeaderSize {
		t.Fatalf("empty ciphertext len = %d, want %d", len(emptyEnc), fileHeaderSize)
	}
	emptyDec, err := c.DecryptData(emptyEnc)
	if err != nil {
		t.Fatalf("DecryptData(empty header): %v", err)
	}
	if len(emptyDec) != 0 {
		t.Fatalf("DecryptData(empty header) = %d bytes, want 0", len(emptyDec))
	}
}

func TestSigV4KnownVector(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.com/bucket/test.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	signRequestV4(
		req,
		"AKIAIOSFODNN7EXAMPLE",
		"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		"auto", "s3", emptyPayloadSHA256, when,
	)
	if got := req.Header.Get("X-Amz-Date"); got != "20130524T000000Z" {
		t.Fatalf("X-Amz-Date = %q", got)
	}
	if got := req.Header.Get("X-Amz-Content-Sha256"); got != emptyPayloadSHA256 {
		t.Fatalf("X-Amz-Content-Sha256 = %q", got)
	}
	const wantAuth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=a2ebba8145b1cb08e36a14e3592a09e839a495037b0a93b27201f5ca3b6f647a"
	if got := req.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("Authorization = %q\nwant %q", got, wantAuth)
	}
}

func TestNewClientEndpointNormalization(t *testing.T) {
	c1, err := NewClient(Config{Endpoint: "example.com", Bucket: "b", CryptPassword: "pw"}, nil)
	if err != nil {
		t.Fatalf("NewClient without scheme: %v", err)
	}
	if c1.cfg.Endpoint != "https://example.com" {
		t.Fatalf("normalized endpoint = %q, want https://example.com", c1.cfg.Endpoint)
	}
	if c1.httpClient != http.DefaultClient {
		t.Fatal("nil httpClient did not default to http.DefaultClient")
	}

	c2, err := NewClient(Config{Endpoint: "http://127.0.0.1:9000/", Bucket: "b", CryptPassword: "pw"}, nil)
	if err != nil {
		t.Fatalf("NewClient http endpoint: %v", err)
	}
	if c2.cfg.Endpoint != "http://127.0.0.1:9000" {
		t.Fatalf("trailing slash endpoint = %q", c2.cfg.Endpoint)
	}
	if c2.basePath != "" {
		t.Fatalf("basePath = %q, want empty", c2.basePath)
	}

	if _, err := NewClient(Config{Endpoint: "", CryptPassword: "pw"}, nil); err == nil {
		t.Fatal("NewClient accepted empty endpoint")
	}
	if _, err := NewClient(Config{Endpoint: "ftp://example.com", CryptPassword: "pw"}, nil); err == nil {
		t.Fatal("NewClient accepted ftp endpoint")
	}
	if _, err := NewClient(Config{Endpoint: "https://", CryptPassword: "pw"}, nil); err == nil {
		t.Fatal("NewClient accepted endpoint without host")
	}
	if _, err := NewClient(Config{Endpoint: "https://example.com", FilenameEncryption: "bogus"}, nil); err == nil {
		t.Fatal("NewClient accepted unsupported filename encryption")
	}
}

func TestNewClientHTTPEndpointPolicy(t *testing.T) {
	for _, endpoint := range []string{
		"http://example.com",
		"http://example.com:9000",
		"http://10.0.0.1:9000",
		"http://192.168.1.10",
		"http://[2001:db8::1]:9000",
	} {
		if _, err := NewClient(Config{Endpoint: endpoint, Bucket: "b", CryptPassword: "pw"}, nil); err == nil {
			t.Errorf("NewClient accepted non-loopback http endpoint %q", endpoint)
		}
	}
	for _, endpoint := range []string{
		"http://127.0.0.1:9000",
		"http://localhost:9000",
		"http://LOCALHOST:9000",
		"http://[::1]:9000",
		"https://example.com",
		"https://10.0.0.1:9000",
		"example.com",
	} {
		if _, err := NewClient(Config{Endpoint: endpoint, Bucket: "b", CryptPassword: "pw"}, nil); err != nil {
			t.Errorf("NewClient rejected valid endpoint %q: %v", endpoint, err)
		}
	}
}

func hmacSHA256Test(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(data))
	return m.Sum(nil)
}

// verifySignedRequest independently recomputes the AWS SigV4 signature from
// the bytes the server actually received.
func verifySignedRequest(r *http.Request, accessKey, secretKey string) error {
	if r.Method != http.MethodGet {
		return fmt.Errorf("method = %s, want GET", r.Method)
	}
	auth := r.Header.Get("Authorization")
	prefix := "AWS4-HMAC-SHA256 Credential=" + accessKey + "/"
	if !strings.HasPrefix(auth, prefix) {
		return fmt.Errorf("Authorization prefix mismatch: %q", auth)
	}
	rest := strings.TrimPrefix(auth, prefix)
	parts := strings.Split(rest, ", ")
	if len(parts) != 3 {
		return fmt.Errorf("Authorization malformed: %q", auth)
	}
	scopeParts := strings.Split(parts[0], "/")
	if len(scopeParts) != 4 || scopeParts[1] != "auto" || scopeParts[2] != "s3" || scopeParts[3] != "aws4_request" {
		return fmt.Errorf("credential scope malformed: %q", parts[0])
	}
	if parts[1] != "SignedHeaders=host;x-amz-content-sha256;x-amz-date" {
		return fmt.Errorf("SignedHeaders malformed: %q", parts[1])
	}
	if !strings.HasPrefix(parts[2], "Signature=") {
		return fmt.Errorf("Signature malformed: %q", parts[2])
	}
	gotSig := strings.TrimPrefix(parts[2], "Signature=")
	dateStamp, amzDate := scopeParts[0], r.Header.Get("X-Amz-Date")
	if amzDate == "" || !strings.HasPrefix(amzDate, dateStamp+"T") {
		return fmt.Errorf("X-Amz-Date %q does not match scope date %q", amzDate, dateStamp)
	}
	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	if payloadHash != emptyPayloadSHA256 {
		return fmt.Errorf("X-Amz-Content-Sha256 = %q", payloadHash)
	}
	rawPath := r.RequestURI
	if idx := strings.IndexByte(rawPath, '?'); idx >= 0 {
		return fmt.Errorf("unexpected query string in %q", rawPath)
	}
	canonicalHeaders := "host:" + r.Host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := "GET\n" + rawPath + "\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadHash
	sum := sha256.Sum256([]byte(canonicalRequest))
	scope := dateStamp + "/auto/s3/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	kDate := hmacSHA256Test([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256Test(kDate, "auto")
	kService := hmacSHA256Test(kRegion, "s3")
	kSigning := hmacSHA256Test(kService, "aws4_request")
	wantSig := hex.EncodeToString(hmacSHA256Test(kSigning, stringToSign))
	if gotSig != wantSig {
		return fmt.Errorf("signature mismatch: got %s want %s", gotSig, wantSig)
	}
	return nil
}

type testRoute struct {
	status int
	body   []byte
}

type testR2Server struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
	rawPaths []string
}

func startTestR2Server(t *testing.T, accessKey, secretKey string, routes map[string]testRoute) *testR2Server {
	t.Helper()
	ts := &testR2Server{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts.mu.Lock()
		ts.requests = append(ts.requests, r.Method+" "+r.RequestURI)
		ts.rawPaths = append(ts.rawPaths, r.RequestURI)
		ts.mu.Unlock()
		if err := verifySignedRequest(r, accessKey, secretKey); err != nil {
			t.Errorf("request signature verification failed: %v", err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		route, ok := routes[r.RequestURI]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if route.status == 0 {
			route.status = http.StatusOK
		}
		if route.status != http.StatusOK {
			http.Error(w, string(route.body), route.status)
			return
		}
		w.WriteHeader(route.status)
		_, _ = w.Write(route.body)
	})
	ts.Server = httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return ts
}

func expectedObjectPath(t *testing.T, c *Cipher, cfg Config, name string) string {
	t.Helper()
	rel := path.Join(cfg.Prefix, name)
	enc, err := c.EncryptFileName(rel)
	if err != nil {
		t.Fatalf("EncryptFileName(%q): %v", rel, err)
	}
	fullKey := strings.TrimLeft(enc, "/")
	if bp := strings.Trim(cfg.BucketPrefix, "/"); bp != "" {
		fullKey = bp + "/" + fullKey
	}
	return "/" + awsURIEncode(cfg.Bucket, true) + "/" + awsURIEncode(fullKey, false)
}

func encryptBytes(t *testing.T, c *Cipher, plain []byte) []byte {
	t.Helper()
	enc, err := c.EncryptData(plain)
	if err != nil {
		t.Fatalf("EncryptData: %v", err)
	}
	return enc
}

func encryptJSON(t *testing.T, c *Cipher, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return encryptBytes(t, c, raw)
}

func TestGetFileEndToEndAndErrors(t *testing.T) {
	cfg := Config{
		Bucket:             "colab-control",
		BucketPrefix:       "tenant A/+",
		Prefix:             "colab-control",
		AccessKeyID:        "test-access",
		SecretAccessKey:    "test-secret",
		CryptPassword:      "r2-password",
		CryptPassword2:     "r2-salt",
		FilenameEncryption: "standard",
	}
	cipher, err := NewCipher(cfg.CryptPassword, cfg.CryptPassword2, false, cfg.FilenameEncryption)
	if err != nil {
		t.Fatal(err)
	}
	routes := map[string]testRoute{}
	payload := []byte("hello from encrypted control plane")
	routes[expectedObjectPath(t, cipher, cfg, "sessions.json")] = testRoute{body: encryptBytes(t, cipher, payload)}
	emptyPath := expectedObjectPath(t, cipher, cfg, "empty.json")
	routes[emptyPath] = testRoute{body: encryptBytes(t, cipher, []byte{})}
	routes[expectedObjectPath(t, cipher, cfg, "boom.json")] = testRoute{
		status: http.StatusInternalServerError,
		body:   []byte("upstream failed"),
	}
	routes[expectedObjectPath(t, cipher, cfg, "corrupt.json")] = testRoute{body: []byte("not encrypted")}

	srv := startTestR2Server(t, cfg.AccessKeyID, cfg.SecretAccessKey, routes)
	cfg.Endpoint = srv.URL
	cl, err := NewClient(cfg, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	got, err := cl.GetFile(context.Background(), "sessions.json")
	if err != nil {
		t.Fatalf("GetFile(sessions.json): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("GetFile payload = %q, want %q", got, payload)
	}
	wantPath := expectedObjectPath(t, cipher, cfg, "sessions.json")
	srv.mu.Lock()
	gotPath := ""
	if len(srv.rawPaths) > 0 {
		gotPath = srv.rawPaths[0]
	}
	srv.mu.Unlock()
	if gotPath != wantPath {
		t.Fatalf("server received path %q, want %q", gotPath, wantPath)
	}
	if !strings.Contains(wantPath, "%20") || !strings.Contains(wantPath, "%2B") {
		t.Fatalf("expected strict S3 percent-encoding in path, got %q", wantPath)
	}

	emptyGot, err := cl.GetFile(context.Background(), "empty.json")
	if err != nil {
		t.Fatalf("GetFile(empty.json): %v", err)
	}
	if len(emptyGot) != 0 {
		t.Fatalf("GetFile(empty.json) = %d bytes, want 0", len(emptyGot))
	}

	if _, err := cl.GetFile(context.Background(), "missing.json"); err != ErrNotFound {
		t.Fatalf("GetFile(404) error = %v, want ErrNotFound", err)
	} else if !errors.Is(err, ErrNotFound) {
		t.Fatal("ErrNotFound is not errors.Is-compatible")
	}

	if _, err := cl.GetFile(context.Background(), "boom.json"); err == nil {
		t.Fatal("GetFile(500) succeeded, want error")
	} else if errors.Is(err, ErrNotFound) {
		t.Fatalf("GetFile(500) error wrapped ErrNotFound: %v", err)
	} else if !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), "upstream failed") {
		t.Fatalf("GetFile(500) error not descriptive: %v", err)
	}

	if _, err := cl.GetFile(context.Background(), "corrupt.json"); err == nil {
		t.Fatal("GetFile(corrupt ciphertext) succeeded, want error")
	}

	// Context cancellation should surface as an error, not a partial result.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cl.GetFile(ctx, "sessions.json"); err == nil {
		t.Fatal("GetFile with canceled context succeeded, want error")
	}
}

func TestGetFileRejectsOversizedResponse(t *testing.T) {
	cfg := Config{
		Bucket:             "colab-control",
		Prefix:             "colab-control",
		AccessKeyID:        "test-access",
		SecretAccessKey:    "test-secret",
		CryptPassword:      "r2-password",
		FilenameEncryption: "off",
	}
	cipher, err := NewCipher(cfg.CryptPassword, cfg.CryptPassword2, false, cfg.FilenameEncryption)
	if err != nil {
		t.Fatal(err)
	}
	oversized := bytes.Repeat([]byte("A"), maxGetFileBytes+1)
	routes := map[string]testRoute{
		expectedObjectPath(t, cipher, cfg, "giant.bin"): {body: oversized},
	}
	srv := startTestR2Server(t, cfg.AccessKeyID, cfg.SecretAccessKey, routes)
	cfg.Endpoint = srv.URL
	cl, err := NewClient(cfg, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	got, err := cl.GetFile(context.Background(), "giant.bin")
	if err == nil {
		t.Fatalf("GetFile accepted %d-byte response (> %d limit)", len(oversized), maxGetFileBytes)
	}
	if got != nil {
		t.Fatalf("GetFile oversized response returned data of len %d", len(got))
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("GetFile oversized response error = %q, want explicit size limit error", err)
	}
}

func TestControlJSONReaders(t *testing.T) {
	cfg := Config{
		Bucket:             "colab-control",
		Prefix:             "colab-control",
		AccessKeyID:        "access-key",
		SecretAccessKey:    "secret-key",
		CryptPassword:      "control-password",
		FilenameEncryption: "standard",
	}
	cipher, err := NewCipher(cfg.CryptPassword, "", false, cfg.FilenameEncryption)
	if err != nil {
		t.Fatal(err)
	}
	sessions := map[string]any{
		"work": map[string]any{
			"name":          "work",
			"token":         "tok-123",
			"url":           "https://colab.example/url",
			"endpoint":      "https://colab.example/endpoint",
			"variant":       "DEFAULT",
			"accelerator":   "NONE",
			"machine_shape": "STANDARD",
			"kernel_id":     "kid-1",
			"session_id":    "sid-1",
			"runtime":       "cpu",
			"vm":            "vm-42",
		},
		"other":  map[string]any{"name": "other", "token": "tok-other", "running": true},
		"broken": "not-an-object",
	}
	control := map[string]any{
		"work":  map[string]any{"status": "running", "ts": int64(1700000000)},
		"other": map[string]any{"status": "stopped", "ts": int64(1)},
	}
	lease := map[string]any{
		"work": map[string]any{
			"owner":       "termux",
			"run_id":      "pid-77",
			"op":          "recycle",
			"expires_ts":  1234.5,
			"acquired_ts": 1000.0,
		},
		"other": map[string]any{
			"owner":      "github-actions",
			"run_id":     "gha-1",
			"op":         "stop",
			"expires_ts": 99.0,
		},
	}
	routes := map[string]testRoute{}
	routes[expectedObjectPath(t, cipher, cfg, "sessions.json")] = testRoute{body: encryptJSON(t, cipher, sessions)}
	routes[expectedObjectPath(t, cipher, cfg, "control.json")] = testRoute{body: encryptJSON(t, cipher, control)}
	routes[expectedObjectPath(t, cipher, cfg, "lease.json")] = testRoute{body: encryptJSON(t, cipher, lease)}

	srv := startTestR2Server(t, cfg.AccessKeyID, cfg.SecretAccessKey, routes)
	cfg.Endpoint = srv.URL
	cl, err := NewClient(cfg, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	entry, raw, err := cl.GetSession(context.Background(), "work")
	if err != nil {
		t.Fatalf("GetSession(work): %v", err)
	}
	if entry.Name != "work" || entry.Token != "tok-123" || entry.URL != "https://colab.example/url" ||
		entry.Endpoint != "https://colab.example/endpoint" || entry.Variant != "DEFAULT" ||
		entry.Accelerator != "NONE" || entry.MachineShape != "STANDARD" ||
		entry.KernelID != "kid-1" || entry.SessionID != "sid-1" {
		t.Fatalf("GetSession(work) parsed unexpected entry: %+v", entry)
	}
	if raw == nil || raw["runtime"] != "cpu" || raw["vm"] != "vm-42" {
		t.Fatalf("GetSession(work) raw map missing extra fields: %#v", raw)
	}
	if entry.Raw == nil || entry.Raw["runtime"] != "cpu" {
		t.Fatalf("SessionEntry.Raw missing extra fields: %#v", entry.Raw)
	}
	if raw["token"] != "tok-123" {
		t.Fatalf("GetSession raw token = %#v", raw["token"])
	}
	if entry, raw, err := cl.GetSession(context.Background(), "ghost"); err != ErrNotFound || entry != nil || raw != nil {
		t.Fatalf("GetSession(ghost) = %+v, %#v, %v; want nil, nil, ErrNotFound", entry, raw, err)
	}
	if _, _, err := cl.GetSession(context.Background(), "broken"); err == nil {
		t.Fatal("GetSession(broken non-object) succeeded, want error")
	}

	state, err := cl.GetControlState(context.Background(), "work")
	if err != nil {
		t.Fatalf("GetControlState(work): %v", err)
	}
	if state.Status != "running" || state.TS != 1700000000 {
		t.Fatalf("GetControlState(work) = %+v", state)
	}
	if state, err := cl.GetControlState(context.Background(), "ghost"); err != ErrNotFound || state != nil {
		t.Fatalf("GetControlState(ghost) = %+v, %v; want nil, ErrNotFound", state, err)
	}

	leaseState, err := cl.GetLease(context.Background(), "work")
	if err != nil {
		t.Fatalf("GetLease(work): %v", err)
	}
	if leaseState.Owner != "termux" || leaseState.RunID != "pid-77" || leaseState.Op != "recycle" || leaseState.ExpiresTS != 1234.5 {
		t.Fatalf("GetLease(work) = %+v", leaseState)
	}
	if leaseState, err := cl.GetLease(context.Background(), "ghost"); err != ErrNotFound || leaseState != nil {
		t.Fatalf("GetLease(ghost) = %+v, %v; want nil, ErrNotFound", leaseState, err)
	}
}

func TestControlJSONReadersMissingFileAndInvalidJSON(t *testing.T) {
	cfg := Config{
		Bucket:             "colab-control",
		Prefix:             "colab-control",
		AccessKeyID:        "access-key",
		SecretAccessKey:    "secret-key",
		CryptPassword:      "control-password",
		FilenameEncryption: "off",
	}
	cipher, err := NewCipher(cfg.CryptPassword, "", false, cfg.FilenameEncryption)
	if err != nil {
		t.Fatal(err)
	}

	// All objects absent -> ErrNotFound for every reader.
	emptySrv := startTestR2Server(t, cfg.AccessKeyID, cfg.SecretAccessKey, map[string]testRoute{})
	emptyCfg := cfg
	emptyCfg.Endpoint = emptySrv.URL
	emptyClient, err := NewClient(emptyCfg, emptySrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if entry, raw, err := emptyClient.GetSession(context.Background(), "work"); err != ErrNotFound || entry != nil || raw != nil {
		t.Fatalf("GetSession missing file = %+v, %#v, %v", entry, raw, err)
	}
	if state, err := emptyClient.GetControlState(context.Background(), "work"); err != ErrNotFound || state != nil {
		t.Fatalf("GetControlState missing file = %+v, %v", state, err)
	}
	if lease, err := emptyClient.GetLease(context.Background(), "work"); err != ErrNotFound || lease != nil {
		t.Fatalf("GetLease missing file = %+v, %v", lease, err)
	}

	// Malformed encrypted JSON -> descriptive error (not ErrNotFound).
	badRoutes := map[string]testRoute{}
	for _, name := range []string{"sessions.json", "control.json", "lease.json"} {
		badRoutes[expectedObjectPath(t, cipher, cfg, name)] = testRoute{body: encryptBytes(t, cipher, []byte("{not json"))}
	}
	badSrv := startTestR2Server(t, cfg.AccessKeyID, cfg.SecretAccessKey, badRoutes)
	badCfg := cfg
	badCfg.Endpoint = badSrv.URL
	badClient, err := NewClient(badCfg, badSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := badClient.GetSession(context.Background(), "work"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("GetSession invalid JSON error = %v", err)
	}
	if _, err := badClient.GetControlState(context.Background(), "work"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("GetControlState invalid JSON error = %v", err)
	}
	if _, err := badClient.GetLease(context.Background(), "work"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("GetLease invalid JSON error = %v", err)
	}
}

func TestReadQuotas(t *testing.T) {
	cfg := Config{
		Bucket:             "colab-control",
		Prefix:             "colab-control",
		AccessKeyID:        "access-key",
		SecretAccessKey:    "secret-key",
		CryptPassword:      "control-password",
		FilenameEncryption: "standard",
	}
	cipher, err := NewCipher(cfg.CryptPassword, "", false, cfg.FilenameEncryption)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("valid_encrypted_quotas", func(t *testing.T) {
		payload := []byte(`{"work":{"used_seconds":120,"limit_seconds":10800},"other":{"note":"raw"}}`)
		routes := map[string]testRoute{
			expectedObjectPath(t, cipher, cfg, "quotas.json"): {body: encryptBytes(t, cipher, payload)},
		}
		srv := startTestR2Server(t, cfg.AccessKeyID, cfg.SecretAccessKey, routes)
		c := cfg
		c.Endpoint = srv.URL
		cl, err := NewClient(c, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		got, err := cl.ReadQuotas(context.Background())
		if err != nil {
			t.Fatalf("ReadQuotas: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("ReadQuotas payload = %q, want %q", got, payload)
		}
	})

	t.Run("missing_file_is_ErrNotFound", func(t *testing.T) {
		srv := startTestR2Server(t, cfg.AccessKeyID, cfg.SecretAccessKey, map[string]testRoute{})
		c := cfg
		c.Endpoint = srv.URL
		cl, err := NewClient(c, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		got, err := cl.ReadQuotas(context.Background())
		if !errors.Is(err, ErrNotFound) || got != nil {
			t.Fatalf("ReadQuotas missing file = %q, %v; want nil, ErrNotFound", got, err)
		}
	})

	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"malformed_json", []byte("{not json")},
		{"json_array", []byte("[1,2,3]")},
		{"json_null", []byte("null")},
		{"json_string", []byte(`"hello"`)},
		{"empty_payload", []byte{}},
	} {
		t.Run("invalid_json_"+tc.name, func(t *testing.T) {
			routes := map[string]testRoute{
				expectedObjectPath(t, cipher, cfg, "quotas.json"): {body: encryptBytes(t, cipher, tc.payload)},
			}
			srv := startTestR2Server(t, cfg.AccessKeyID, cfg.SecretAccessKey, routes)
			c := cfg
			c.Endpoint = srv.URL
			cl, err := NewClient(c, srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			got, err := cl.ReadQuotas(context.Background())
			if err == nil || errors.Is(err, ErrNotFound) {
				t.Fatalf("ReadQuotas invalid JSON (%s) = %q, %v; want descriptive error", tc.name, got, err)
			}
			if got != nil {
				t.Fatalf("ReadQuotas invalid JSON (%s) returned data %q", tc.name, got)
			}
		})
	}

	t.Run("tampered_ciphertext_fails", func(t *testing.T) {
		payload := []byte(`{"work":{"used_seconds":1}}`)
		tampered := encryptBytes(t, cipher, payload)
		tampered[len(tampered)-1] ^= 0x01
		routes := map[string]testRoute{
			expectedObjectPath(t, cipher, cfg, "quotas.json"): {body: tampered},
		}
		srv := startTestR2Server(t, cfg.AccessKeyID, cfg.SecretAccessKey, routes)
		c := cfg
		c.Endpoint = srv.URL
		cl, err := NewClient(c, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		got, err := cl.ReadQuotas(context.Background())
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Fatalf("ReadQuotas tampered ciphertext = %q, %v; want decrypt error", got, err)
		}
		if got != nil {
			t.Fatalf("ReadQuotas tampered ciphertext returned data %q", got)
		}
	})
}
