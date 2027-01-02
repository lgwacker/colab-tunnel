package bundle

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	s = strings.ReplaceAll(strings.ReplaceAll(s, " ", ""), "\n", "")
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func TestChaCha20Poly1305RFC8439Vector(t *testing.T) {
	// RFC 8439, Section 2.8.2 (AEAD_CHACHA20_POLY1305).
	key := mustHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := mustHex(t, "070000004041424344454647")
	aad := mustHex(t, "50515253c0c1c2c3c4c5c6c7")
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCiphertext := mustHex(t, "d31a8d34648e60db7b86afbc53ef7ec2"+
		"a4aded51296e08fea9e2b5a736ee62d6"+
		"3dbea45e8ca9671282fafb69da92728b"+
		"1a71de0a9e060b2905d6a5b67ecd3b36"+
		"92ddbd7f2d778b8c9803aee328091b58"+
		"fab324e4fad675945585808b4831d7bc"+
		"3ff4def08e4b7a9de576d26586cec64b"+
		"6116")
	wantTag := mustHex(t, "1ae10b594f09e26a7e902ecbd0600691")
	want := append(append([]byte(nil), wantCiphertext...), wantTag...)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("chacha20poly1305.New: %v", err)
	}
	got := aead.Seal(nil, nonce, plaintext, aad)
	if !bytes.Equal(got, want) {
		t.Fatalf("Seal mismatch:\n got %x\nwant %x", got, want)
	}
	opened, err := aead.Open(nil, nonce, want, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("Open plaintext = %q, want %q", opened, plaintext)
	}
	// Tampering with the AAD must fail authentication.
	if _, err := aead.Open(nil, nonce, want, append(aad, 0x00)); err == nil {
		t.Fatal("Open succeeded with tampered AAD")
	}
}

func validPayload() *Payload {
	return &Payload{
		Version:          BundleVersion,
		SessionName:      "work",
		SSHPrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZQ==\n-----END OPENSSH PRIVATE KEY-----\n",
		SSHPublicKey:     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakePublicKey user@host",
		OAuth: OAuthConfig{
			ClientID:     "client-id.apps.googleusercontent.com",
			ClientSecret: "client-secret",
			RefreshToken: "refresh-token",
			TokenURI:     "https://oauth2.googleapis.com/token",
		},
		R2Crypt: R2CryptConfig{
			Endpoint:           "https://example.r2.cloudflarestorage.com",
			Bucket:             "colab-control",
			BucketPrefix:       "prefix/",
			Prefix:             "colab-control",
			AccessKeyID:        "access-key-id",
			SecretAccessKey:    "secret-access-key",
			CryptPassword:      "crypt-password",
			PasswordIsObscured: false,
			FilenameEncryption: "standard",
		},
		Forwards: []ForwardRule{
			{Name: "opencode", Enabled: true, LocalPort: 49377, RemoteHost: "127.0.0.1", RemotePort: 4096},
			{Name: "disabled-same-port", Enabled: false, LocalPort: 49377, RemoteHost: "127.0.0.1", RemotePort: 3773},
		},
		ReverseSocksPort:   49379,
		IdleTimeoutSeconds: 300,
	}
}

func parseEnvelope(t *testing.T, raw []byte) Envelope {
	t.Helper()
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("json.Unmarshal envelope: %v", err)
	}
	return env
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	payload := validPayload()
	if err := payload.Validate(); err != nil {
		t.Fatalf("validPayload().Validate() = %v", err)
	}
	bundleBytes, err := Encrypt(payload, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	env := parseEnvelope(t, bundleBytes)
	if env.Version != BundleVersion {
		t.Fatalf("Envelope.Version = %d, want %d", env.Version, BundleVersion)
	}
	if env.KDF != "pbkdf2-hmac-sha256" {
		t.Fatalf("Envelope.KDF = %q", env.KDF)
	}
	if env.Iterations != DefaultIterations {
		t.Fatalf("Envelope.Iterations = %d, want %d", env.Iterations, DefaultIterations)
	}
	if env.Cipher != "chacha20-poly1305" {
		t.Fatalf("Envelope.Cipher = %q", env.Cipher)
	}
	if env.AAD != BundleAAD {
		t.Fatalf("Envelope.AAD = %q, want %q", env.AAD, BundleAAD)
	}
	salt, err := base64.StdEncoding.DecodeString(env.SaltB64)
	if err != nil || len(salt) != 16 {
		t.Fatalf("salt len=%d err=%v, want 16 bytes", len(salt), err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil || len(nonce) != 12 {
		t.Fatalf("nonce len=%d err=%v, want 12 bytes", len(nonce), err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil || len(ciphertext) == 0 {
		t.Fatalf("ciphertext len=%d err=%v, want non-empty", len(ciphertext), err)
	}
	if bytes.Contains(ciphertext, []byte("refresh-token")) || bytes.Contains(bundleBytes, []byte("refresh-token")) {
		t.Fatal("bundle leaked plaintext refresh token")
	}

	decrypted, err := Decrypt(bundleBytes, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !reflect.DeepEqual(decrypted, payload) {
		t.Fatalf("roundtrip payload mismatch:\n got %#v\nwant %#v", decrypted, payload)
	}

	// Fresh salt and nonce per encryption.
	bundleBytes2, err := Encrypt(payload, "correct horse battery staple")
	if err != nil {
		t.Fatalf("second Encrypt: %v", err)
	}
	env2 := parseEnvelope(t, bundleBytes2)
	if env.SaltB64 == env2.SaltB64 {
		t.Fatal("two Encrypt calls reused the same salt")
	}
	if env.NonceB64 == env2.NonceB64 {
		t.Fatal("two Encrypt calls reused the same nonce")
	}
	if env.CiphertextB64 == env2.CiphertextB64 {
		t.Fatal("two Encrypt calls produced identical ciphertext")
	}
}

func TestDecryptWrongPassphrase(t *testing.T) {
	if DefaultIterations != 600000 {
		t.Fatalf("DefaultIterations = %d, want 600000", DefaultIterations)
	}
	bundleBytes, err := Encrypt(validPayload(), "right-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if payload, err := Decrypt(bundleBytes, "wrong-passphrase"); err == nil {
		t.Fatalf("Decrypt with wrong passphrase returned %+v", payload)
	}
	if payload, err := Decrypt(bundleBytes, ""); err == nil {
		t.Fatalf("Decrypt with empty passphrase returned %+v", payload)
	}
}

func sealEnvelope(t *testing.T, payloadJSON []byte, passphrase string, iterations int, sealAAD string) []byte {
	t.Helper()
	salt := bytes.Repeat([]byte{0x11}, 16)
	nonce := bytes.Repeat([]byte{0x22}, 12)
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, iterations, 32)
	if err != nil {
		t.Fatalf("pbkdf2.Key: %v", err)
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("chacha20poly1305.New: %v", err)
	}
	ciphertext := aead.Seal(nil, nonce, payloadJSON, []byte(sealAAD))
	env := Envelope{
		Version:       BundleVersion,
		KDF:           "pbkdf2-hmac-sha256",
		Iterations:    iterations,
		Cipher:        "chacha20-poly1305",
		AAD:           BundleAAD,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func resealEnvelope(t *testing.T, env Envelope) []byte {
	t.Helper()
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mutateCiphertext(t *testing.T, env *Envelope) {
	t.Helper()
	ct, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil || len(ct) == 0 {
		t.Fatalf("decode ciphertext: len=%d err=%v", len(ct), err)
	}
	ct[len(ct)-1] ^= 0x01
	env.CiphertextB64 = base64.StdEncoding.EncodeToString(ct)
}

func TestDecryptTamperedAndInvalidEnvelopes(t *testing.T) {
	passphrase := "right-passphrase"
	payloadJSON, err := json.Marshal(validPayload())
	if err != nil {
		t.Fatal(err)
	}
	// Use the minimum allowed iteration count so the many tamper cases stay
	// fast under -race; Encrypt/Decrypt at DefaultIterations is covered above.
	validBundle := sealEnvelope(t, payloadJSON, passphrase, minIterations, BundleAAD)
	baseEnv := parseEnvelope(t, validBundle)

	t.Run("tampered ciphertext", func(t *testing.T) {
		env := baseEnv
		mutateCiphertext(t, &env)
		if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
			t.Fatal("Decrypt accepted tampered ciphertext")
		}
	})
	t.Run("tampered salt", func(t *testing.T) {
		env := baseEnv
		salt, err := base64.StdEncoding.DecodeString(env.SaltB64)
		if err != nil {
			t.Fatal(err)
		}
		salt[0] ^= 0xff
		env.SaltB64 = base64.StdEncoding.EncodeToString(salt)
		if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
			t.Fatal("Decrypt accepted tampered salt")
		}
	})
	t.Run("tampered nonce", func(t *testing.T) {
		env := baseEnv
		nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
		if err != nil {
			t.Fatal(err)
		}
		nonce[0] ^= 0xff
		env.NonceB64 = base64.StdEncoding.EncodeToString(nonce)
		if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
			t.Fatal("Decrypt accepted tampered nonce")
		}
	})
	t.Run("tampered AAD field", func(t *testing.T) {
		env := baseEnv
		env.AAD = "wrong-aad"
		if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
			t.Fatal("Decrypt accepted tampered AAD field")
		}
	})
	t.Run("AAD not actually used for seal", func(t *testing.T) {
		// Envelope claims the right AAD, but ciphertext was sealed under a
		// different AAD; AEAD verification must still reject it.
		raw := sealEnvelope(t, payloadJSON, passphrase, minIterations, "different-aad")
		if _, err := Decrypt(raw, passphrase); err == nil {
			t.Fatal("Decrypt accepted ciphertext sealed with wrong AAD")
		}
	})
	t.Run("tampered version", func(t *testing.T) {
		env := baseEnv
		env.Version = 2
		if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
			t.Fatal("Decrypt accepted version 2")
		}
	})
	t.Run("wrong KDF", func(t *testing.T) {
		env := baseEnv
		env.KDF = "scrypt"
		if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
			t.Fatal("Decrypt accepted wrong KDF")
		}
	})
	t.Run("wrong cipher", func(t *testing.T) {
		env := baseEnv
		env.Cipher = "aes-256-gcm"
		if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
			t.Fatal("Decrypt accepted wrong cipher")
		}
	})
	t.Run("iterations below minimum", func(t *testing.T) {
		env := baseEnv
		env.Iterations = minIterations - 1
		if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
			t.Fatalf("Decrypt accepted iterations %d", env.Iterations)
		}
	})
	t.Run("zero iterations", func(t *testing.T) {
		env := baseEnv
		env.Iterations = 0
		if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
			t.Fatal("Decrypt accepted zero iterations")
		}
	})
	t.Run("salt wrong length", func(t *testing.T) {
		env := baseEnv
		env.SaltB64 = base64.StdEncoding.EncodeToString(make([]byte, 15))
		if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
			t.Fatal("Decrypt accepted 15-byte salt")
		}
	})
	t.Run("nonce wrong length", func(t *testing.T) {
		env := baseEnv
		env.NonceB64 = base64.StdEncoding.EncodeToString(make([]byte, 11))
		if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
			t.Fatal("Decrypt accepted 11-byte nonce")
		}
	})
	t.Run("invalid base64", func(t *testing.T) {
		for _, mutate := range []func(*Envelope){
			func(e *Envelope) { e.SaltB64 = "%%%" },
			func(e *Envelope) { e.NonceB64 = "%%%" },
			func(e *Envelope) { e.CiphertextB64 = "%%%" },
		} {
			env := baseEnv
			mutate(&env)
			if _, err := Decrypt(resealEnvelope(t, env), passphrase); err == nil {
				t.Fatal("Decrypt accepted invalid base64")
			}
		}
	})
	t.Run("malformed envelope JSON", func(t *testing.T) {
		for _, raw := range [][]byte{nil, {}, []byte("null"), []byte("{"), []byte("[]")} {
			if _, err := Decrypt(raw, passphrase); err == nil {
				t.Fatalf("Decrypt(%q) succeeded, want error", raw)
			}
		}
	})
}

func TestDecryptIterationsBoundaryAndPayloadValidation(t *testing.T) {
	passphrase := "boundary-passphrase"
	payload := validPayload()
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	// Exactly the minimum iteration count is accepted.
	raw := sealEnvelope(t, payloadJSON, passphrase, minIterations, BundleAAD)
	got, err := Decrypt(raw, passphrase)
	if err != nil {
		t.Fatalf("Decrypt at minIterations: %v", err)
	}
	if !reflect.DeepEqual(got, payload) {
		t.Fatalf("boundary decrypt mismatch: %#v", got)
	}

	// A structurally valid envelope whose plaintext payload is invalid must
	// fail payload validation after decryption.
	invalidPayloads := [][]byte{
		[]byte(`{"version":1,"session_name":""}`),
		[]byte(`{"version":99,"session_name":"work"}`),
		[]byte(`not-json`),
	}
	for _, bad := range invalidPayloads {
		raw := sealEnvelope(t, bad, passphrase, minIterations, BundleAAD)
		if got, err := Decrypt(raw, passphrase); err == nil {
			t.Fatalf("Decrypt valid envelope with invalid payload %q returned %+v", bad, got)
		}
	}
}

func TestDecryptIterationsUpperBoundAndRoundtrip(t *testing.T) {
	if maxIterations != 2_000_000 {
		t.Fatalf("maxIterations = %d, want 2000000", maxIterations)
	}
	passphrase := "upper-bound-passphrase"
	payload := validPayload()
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}

	// Iteration counts above maxIterations must be rejected before key
	// derivation so a hostile bundle cannot pin the CPU.
	t.Run("above_maximum_rejected", func(t *testing.T) {
		base := parseEnvelope(t, sealEnvelope(t, payloadJSON, passphrase, minIterations, BundleAAD))
		for _, iterations := range []int{maxIterations + 1, maxIterations * 10} {
			env := base
			env.Iterations = iterations
			_, err := Decrypt(resealEnvelope(t, env), passphrase)
			if err == nil {
				t.Fatalf("Decrypt accepted iterations %d above maxIterations %d", iterations, maxIterations)
			}
			if !strings.Contains(err.Error(), "iterations") {
				t.Fatalf("error %q does not mention iterations", err)
			}
		}
	})

	t.Run("roundtrip_minimum_iterations", func(t *testing.T) {
		raw := sealEnvelope(t, payloadJSON, passphrase, minIterations, BundleAAD)
		got, err := Decrypt(raw, passphrase)
		if err != nil {
			t.Fatalf("Decrypt at minIterations: %v", err)
		}
		if !reflect.DeepEqual(got, payload) {
			t.Fatalf("roundtrip payload mismatch:\n got %#v\nwant %#v", got, payload)
		}
	})
}

func TestEncryptRejectsInvalidInputs(t *testing.T) {
	if _, err := Encrypt(validPayload(), ""); err == nil {
		t.Fatal("Encrypt accepted empty passphrase")
	}
	if _, err := Encrypt(nil, "pw"); err == nil {
		t.Fatal("Encrypt accepted nil payload")
	}
	bad := validPayload()
	bad.SessionName = ""
	if _, err := Encrypt(bad, "pw"); err == nil {
		t.Fatal("Encrypt accepted invalid payload")
	}
}

func TestPayloadValidateEdgeCases(t *testing.T) {
	if err := validPayload().Validate(); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}

	// nil receiver must be rejected, not panic.
	var nilPayload *Payload
	if err := nilPayload.Validate(); err == nil {
		t.Fatal("nil Payload.Validate() returned nil")
	}

	// Valid optional variations.
	t.Run("valid optional edges", func(t *testing.T) {
		cases := []func(*Payload){
			func(p *Payload) { p.R2Crypt.FilenameEncryption = "" },
			func(p *Payload) { p.R2Crypt.FilenameEncryption = "off" },
			func(p *Payload) {
				p.OAuth.ClientSecret = ""
				p.OAuth.TokenURI = ""
			},
			func(p *Payload) { p.ReverseSocksPort = 0 },
			func(p *Payload) { p.ReverseSocksPort = 65535 },
			func(p *Payload) { p.DeviceControlPort = 0 },
			func(p *Payload) { p.DeviceControlPort = 49380 },
			func(p *Payload) { p.DeviceControlPort = 65535 },
			func(p *Payload) { p.IdleTimeoutSeconds = 0 },
			func(p *Payload) { p.Forwards = nil },
			func(p *Payload) {
				p.Forwards = []ForwardRule{
					{Name: "a", Enabled: true, LocalPort: 5000, RemoteHost: "127.0.0.1", RemotePort: 1},
					{Name: "b", Enabled: false, LocalPort: 5000, RemoteHost: "127.0.0.1", RemotePort: 2},
				}
			},
			func(p *Payload) {
				p.Forwards = []ForwardRule{
					{Name: "a", Enabled: false, LocalPort: 5000, RemoteHost: "127.0.0.1", RemotePort: 1},
					{Name: "b", Enabled: false, LocalPort: 5000, RemoteHost: "127.0.0.1", RemotePort: 2},
				}
			},
		}
		for i, mutate := range cases {
			p := validPayload()
			mutate(p)
			if err := p.Validate(); err != nil {
				t.Fatalf("valid edge case %d rejected: %v", i, err)
			}
		}
	})

	invalidCases := []struct {
		name   string
		mutate func(*Payload)
	}{
		{"version 0", func(p *Payload) { p.Version = 0 }},
		{"version 2", func(p *Payload) { p.Version = 2 }},
		{"empty session name", func(p *Payload) { p.SessionName = "" }},
		{"whitespace session name", func(p *Payload) { p.SessionName = "   " }},
		{"missing ssh private key", func(p *Payload) { p.SSHPrivateKeyPEM = "" }},
		{"whitespace ssh private key", func(p *Payload) { p.SSHPrivateKeyPEM = " \n\t " }},
		{"missing ssh public key", func(p *Payload) { p.SSHPublicKey = "" }},
		{"missing oauth client id", func(p *Payload) { p.OAuth.ClientID = "" }},
		{"missing oauth refresh token", func(p *Payload) { p.OAuth.RefreshToken = "" }},
		{"missing r2crypt endpoint", func(p *Payload) { p.R2Crypt.Endpoint = "" }},
		{"missing r2crypt bucket", func(p *Payload) { p.R2Crypt.Bucket = "" }},
		{"missing r2crypt access key", func(p *Payload) { p.R2Crypt.AccessKeyID = "" }},
		{"missing r2crypt secret key", func(p *Payload) { p.R2Crypt.SecretAccessKey = "" }},
		{"missing r2crypt crypt password", func(p *Payload) { p.R2Crypt.CryptPassword = "" }},
		{"unsupported filename encryption", func(p *Payload) { p.R2Crypt.FilenameEncryption = "obfuscate" }},
		{"forward local port zero", func(p *Payload) { p.Forwards[0].LocalPort = 0 }},
		{"forward local port negative", func(p *Payload) { p.Forwards[0].LocalPort = -1 }},
		{"forward local port too high", func(p *Payload) { p.Forwards[0].LocalPort = 65536 }},
		{"forward remote port zero", func(p *Payload) { p.Forwards[0].RemotePort = 0 }},
		{"forward remote port negative", func(p *Payload) { p.Forwards[0].RemotePort = -2 }},
		{"forward remote port too high", func(p *Payload) { p.Forwards[0].RemotePort = 65536 }},
		{"disabled forward invalid local port", func(p *Payload) { p.Forwards[1].LocalPort = 0 }},
		{"disabled forward invalid remote port", func(p *Payload) { p.Forwards[1].RemotePort = 70000 }},
		{"duplicate enabled local port", func(p *Payload) {
			p.Forwards = []ForwardRule{
				{Name: "a", Enabled: true, LocalPort: 5000, RemoteHost: "127.0.0.1", RemotePort: 1},
				{Name: "b", Enabled: true, LocalPort: 5000, RemoteHost: "127.0.0.1", RemotePort: 2},
			}
		}},
		{"reverse socks port negative", func(p *Payload) { p.ReverseSocksPort = -1 }},
		{"reverse socks port too high", func(p *Payload) { p.ReverseSocksPort = 65536 }},
		{"device control port negative", func(p *Payload) { p.DeviceControlPort = -1 }},
		{"device control port too high", func(p *Payload) { p.DeviceControlPort = 65536 }},
		{"idle timeout negative", func(p *Payload) { p.IdleTimeoutSeconds = -1 }},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := validPayload()
			tc.mutate(p)
			if err := p.Validate(); err == nil {
				t.Fatalf("%s: Validate() returned nil", tc.name)
			}
		})
	}
}

func TestPayloadDeviceControlPort(t *testing.T) {
	if DefaultDeviceControlPort != 49380 {
		t.Fatalf("DefaultDeviceControlPort = %d, want 49380", DefaultDeviceControlPort)
	}

	// Backward compatibility: an existing encrypted bundle without the
	// device_control_port field decrypts to 0 (meaning the 49380 default) and
	// remains valid.
	t.Run("backward_compatible_zero_default", func(t *testing.T) {
		passphrase := "legacy-bundle-passphrase"
		legacyPayload := validPayload()
		if legacyPayload.DeviceControlPort != 0 {
			t.Fatalf("validPayload DeviceControlPort = %d, want zero default", legacyPayload.DeviceControlPort)
		}
		rawPayload, err := json.Marshal(legacyPayload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		var rawMap map[string]any
		if err := json.Unmarshal(rawPayload, &rawMap); err != nil {
			t.Fatalf("unmarshal payload map: %v", err)
		}
		if _, ok := rawMap["device_control_port"]; ok {
			t.Fatal("zero DeviceControlPort should be omitted from JSON")
		}
		legacyBundle := sealEnvelope(t, rawPayload, passphrase, minIterations, BundleAAD)
		decrypted, err := Decrypt(legacyBundle, passphrase)
		if err != nil {
			t.Fatalf("Decrypt(legacy bundle): %v", err)
		}
		if decrypted.DeviceControlPort != 0 {
			t.Fatalf("decrypted DeviceControlPort = %d, want 0", decrypted.DeviceControlPort)
		}
		if err := decrypted.Validate(); err != nil {
			t.Fatalf("legacy decrypted payload Validate: %v", err)
		}
	})

	// Explicit valid port round-trips through encryption and JSON.
	t.Run("valid_port_roundtrip", func(t *testing.T) {
		payload := validPayload()
		payload.DeviceControlPort = 49380
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		if !strings.Contains(string(encoded), `"device_control_port":49380`) {
			t.Fatalf("payload JSON missing device_control_port: %s", encoded)
		}
		bundleBytes, err := Encrypt(payload, "device-control-passphrase")
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		decrypted, err := Decrypt(bundleBytes, "device-control-passphrase")
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if decrypted.DeviceControlPort != 49380 {
			t.Fatalf("decrypted DeviceControlPort = %d, want 49380", decrypted.DeviceControlPort)
		}
		// Boundary valid values.
		for _, port := range []int{1, 49380, 65535} {
			p := validPayload()
			p.DeviceControlPort = port
			if err := p.Validate(); err != nil {
				t.Fatalf("DeviceControlPort %d rejected: %v", port, err)
			}
		}
	})

	t.Run("invalid_ports_rejected", func(t *testing.T) {
		for _, port := range []int{-1, -49380, 65536, 70000} {
			p := validPayload()
			p.DeviceControlPort = port
			err := p.Validate()
			if err == nil {
				t.Fatalf("DeviceControlPort %d accepted, want error", port)
			}
			if !strings.Contains(err.Error(), "device_control_port") {
				t.Fatalf("error %q does not mention device_control_port", err)
			}
			if _, encErr := Encrypt(p, "pw"); encErr == nil {
				t.Fatalf("Encrypt accepted DeviceControlPort %d", port)
			}
		}
	})
}

func TestPayloadReconnectGraceSeconds(t *testing.T) {
	if DefaultReconnectGraceSeconds != 120 {
		t.Fatalf("DefaultReconnectGraceSeconds = %d, want 120", DefaultReconnectGraceSeconds)
	}

	t.Run("nil_receiver_default", func(t *testing.T) {
		var nilPayload *Payload
		if got := nilPayload.EffectiveReconnectGraceSeconds(); got != 120 {
			t.Fatalf("nil Payload.EffectiveReconnectGraceSeconds() = %d, want 120", got)
		}
	})

	// Backward compatibility: an existing encrypted bundle without the
	// reconnect_grace_seconds field decrypts with a nil pointer, defaults to
	// 120, and remains valid.
	t.Run("backward_compatible_omitted_default", func(t *testing.T) {
		passphrase := "legacy-reconnect-bundle-passphrase"
		legacyPayload := validPayload()
		if legacyPayload.ReconnectGraceSeconds != nil {
			t.Fatalf("validPayload ReconnectGraceSeconds = %v, want nil default", *legacyPayload.ReconnectGraceSeconds)
		}
		rawPayload, err := json.Marshal(legacyPayload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		var rawMap map[string]any
		if err := json.Unmarshal(rawPayload, &rawMap); err != nil {
			t.Fatalf("unmarshal payload map: %v", err)
		}
		if _, ok := rawMap["reconnect_grace_seconds"]; ok {
			t.Fatal("nil ReconnectGraceSeconds should be omitted from JSON")
		}
		legacyBundle := sealEnvelope(t, rawPayload, passphrase, minIterations, BundleAAD)
		decrypted, err := Decrypt(legacyBundle, passphrase)
		if err != nil {
			t.Fatalf("Decrypt(legacy bundle): %v", err)
		}
		if decrypted.ReconnectGraceSeconds != nil {
			t.Fatalf("decrypted legacy ReconnectGraceSeconds = %d, want nil", *decrypted.ReconnectGraceSeconds)
		}
		if got := decrypted.EffectiveReconnectGraceSeconds(); got != DefaultReconnectGraceSeconds {
			t.Fatalf("decrypted legacy EffectiveReconnectGraceSeconds() = %d, want %d", got, DefaultReconnectGraceSeconds)
		}
		if err := decrypted.Validate(); err != nil {
			t.Fatalf("legacy decrypted payload Validate: %v", err)
		}
	})

	// Explicit 0 disables the reconnect grace period and must be preserved
	// through JSON and Encrypt/Decrypt (non-nil pointer to 0).
	t.Run("explicit_zero_roundtrip", func(t *testing.T) {
		zero := 0
		payload := validPayload()
		payload.ReconnectGraceSeconds = &zero
		if err := payload.Validate(); err != nil {
			t.Fatalf("explicit 0 Validate: %v", err)
		}
		if got := payload.EffectiveReconnectGraceSeconds(); got != 0 {
			t.Fatalf("EffectiveReconnectGraceSeconds() = %d, want 0", got)
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		if !strings.Contains(string(encoded), `"reconnect_grace_seconds":0`) {
			t.Fatalf("payload JSON missing reconnect_grace_seconds:0: %s", encoded)
		}
		var jsonDecoded Payload
		if err := json.Unmarshal(encoded, &jsonDecoded); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		if jsonDecoded.ReconnectGraceSeconds == nil || *jsonDecoded.ReconnectGraceSeconds != 0 {
			t.Fatalf("JSON roundtrip ReconnectGraceSeconds = %v, want non-nil pointer to 0", jsonDecoded.ReconnectGraceSeconds)
		}
		if got := jsonDecoded.EffectiveReconnectGraceSeconds(); got != 0 {
			t.Fatalf("JSON roundtrip EffectiveReconnectGraceSeconds() = %d, want 0", got)
		}

		passphrase := "reconnect-grace-zero-passphrase"
		bundleBytes, err := Encrypt(payload, passphrase)
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		decrypted, err := Decrypt(bundleBytes, passphrase)
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if decrypted.ReconnectGraceSeconds == nil || *decrypted.ReconnectGraceSeconds != 0 {
			t.Fatalf("Encrypt/Decrypt roundtrip ReconnectGraceSeconds = %v, want non-nil pointer to 0", decrypted.ReconnectGraceSeconds)
		}
		if got := decrypted.EffectiveReconnectGraceSeconds(); got != 0 {
			t.Fatalf("Encrypt/Decrypt roundtrip EffectiveReconnectGraceSeconds() = %d, want 0", got)
		}
		if err := decrypted.Validate(); err != nil {
			t.Fatalf("decrypted payload Validate: %v", err)
		}
	})

	t.Run("positive_values_roundtrip", func(t *testing.T) {
		passphrase := "reconnect-grace-positive-passphrase"
		for _, grace := range []int{120, 300, 900} {
			g := grace
			payload := validPayload()
			payload.ReconnectGraceSeconds = &g
			if err := payload.Validate(); err != nil {
				t.Fatalf("ReconnectGraceSeconds %d rejected: %v", grace, err)
			}
			if got := payload.EffectiveReconnectGraceSeconds(); got != grace {
				t.Fatalf("EffectiveReconnectGraceSeconds() = %d, want %d", got, grace)
			}
			encoded, err := json.Marshal(payload)
			if err != nil {
				t.Fatalf("marshal payload (%d): %v", grace, err)
			}
			if !strings.Contains(string(encoded), fmt.Sprintf(`"reconnect_grace_seconds":%d`, grace)) {
				t.Fatalf("payload JSON missing reconnect_grace_seconds:%d: %s", grace, encoded)
			}
			var jsonDecoded Payload
			if err := json.Unmarshal(encoded, &jsonDecoded); err != nil {
				t.Fatalf("unmarshal payload (%d): %v", grace, err)
			}
			if jsonDecoded.ReconnectGraceSeconds == nil || *jsonDecoded.ReconnectGraceSeconds != grace {
				t.Fatalf("JSON roundtrip ReconnectGraceSeconds = %v, want %d", jsonDecoded.ReconnectGraceSeconds, grace)
			}
			// Seal at minIterations so the -race run stays fast; full
			// Encrypt/Decrypt is covered by explicit_zero_roundtrip.
			bundleBytes := sealEnvelope(t, encoded, passphrase, minIterations, BundleAAD)
			decrypted, err := Decrypt(bundleBytes, passphrase)
			if err != nil {
				t.Fatalf("Decrypt (%d): %v", grace, err)
			}
			if decrypted.ReconnectGraceSeconds == nil || *decrypted.ReconnectGraceSeconds != grace {
				t.Fatalf("Encrypt/Decrypt roundtrip ReconnectGraceSeconds = %v, want %d", decrypted.ReconnectGraceSeconds, grace)
			}
			if got := decrypted.EffectiveReconnectGraceSeconds(); got != grace {
				t.Fatalf("Encrypt/Decrypt roundtrip EffectiveReconnectGraceSeconds() = %d, want %d", got, grace)
			}
			if err := decrypted.Validate(); err != nil {
				t.Fatalf("decrypted payload (%d) Validate: %v", grace, err)
			}
		}
	})

	t.Run("negative_values_rejected", func(t *testing.T) {
		for _, grace := range []int{-1, -120} {
			g := grace
			p := validPayload()
			p.ReconnectGraceSeconds = &g
			err := p.Validate()
			if err == nil {
				t.Fatalf("ReconnectGraceSeconds %d accepted, want error", grace)
			}
			if !strings.Contains(err.Error(), "reconnect_grace_seconds") {
				t.Fatalf("error %q does not mention reconnect_grace_seconds", err)
			}
			if _, encErr := Encrypt(p, "pw"); encErr == nil {
				t.Fatalf("Encrypt accepted ReconnectGraceSeconds %d", grace)
			}
		}
	})
}
