package protocol

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
)

// RandomBytes returns n cryptographically random bytes.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic("flame: crypto/rand failed: " + err.Error())
	}
	return b
}

// RandomHex returns n random bytes hex-encoded (2n characters).
func RandomHex(n int) string { return hex.EncodeToString(RandomBytes(n)) }

// RandomToken returns a URL-safe random token of n bytes.
func RandomToken(n int) string { return base64.RawURLEncoding.EncodeToString(RandomBytes(n)) }

// RandomPassword returns a URL-safe random password.
func RandomPassword() string { return base64.RawURLEncoding.EncodeToString(RandomBytes(18)) }

// NewUUID returns a random RFC 4122 version 4 UUID.
func NewUUID() string {
	b := RandomBytes(16)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// HashToken returns the hex sha256 of a secret (used for session/node/api tokens).
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func clampScalar(b []byte) {
	b[0] &= 248
	b[31] &= 127
	b[31] |= 64
}

// NewX25519Keypair returns a raw-URL-base64 (private, public) key pair.
// It is used for both VLESS Reality and WireGuard keys, matching what
// `xray x25519` and `wg genkey`/`wg pubkey` produce.
func NewX25519Keypair() (privB64, pubB64 string, err error) {
	priv := RandomBytes(32)
	clampScalar(priv)
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	pub := key.PublicKey().Bytes()
	return base64.RawURLEncoding.EncodeToString(priv), base64.RawURLEncoding.EncodeToString(pub), nil
}

// X25519Public derives the raw-URL-base64 public key from a private key.
func X25519Public(privB64 string) (string, error) {
	priv, err := base64.RawURLEncoding.DecodeString(privB64)
	if err != nil {
		// also accept padded std encoding
		if p2, e2 := base64.StdEncoding.DecodeString(privB64); e2 == nil {
			priv = p2
		} else {
			return "", fmt.Errorf("decode private key: %w", err)
		}
	}
	if len(priv) != 32 {
		return "", fmt.Errorf("private key must be 32 bytes")
	}
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// NewShortID returns a random Reality short id (8 hex chars by default).
func NewShortID() string { return RandomHex(4) }

// WGServerPrefix returns the /24 prefix used by a WireGuard inbound:
// 10.66.<inboundID mod 250 + 1>. Server tunnel address is .1, clients start at .2.
func WGServerPrefix(inboundID int64) [3]byte {
	octet := byte((inboundID % 250) + 1)
	return [3]byte{10, 66, octet}
}

// WGServerAddress returns the server tunnel address (CIDR) and prefix.
func WGServerAddress(inboundID int64) (string, [3]byte) {
	p := WGServerPrefix(inboundID)
	return fmt.Sprintf("%d.%d.%d.1/24", p[0], p[1], p[2]), p
}

// WGClientHost returns the host part assigned to a client inside a WG subnet.
func WGClientHost(clientID int64) byte {
	if clientID < 1 {
		return 2
	}
	return byte((clientID % 253) + 2)
}

// WGClientAddress returns the client's tunnel address (CIDR) in a WG inbound.
func WGClientAddress(inboundID, clientID int64) string {
	p := WGServerPrefix(inboundID)
	return fmt.Sprintf("%d.%d.%d.%d/32", p[0], p[1], p[2], WGClientHost(clientID))
}

// SSTPServerPrefix returns the /24 prefix used by an SSTP inbound: 10.77.<octet>.
func SSTPServerPrefix(inboundID int64) [3]byte {
	octet := byte((inboundID % 250) + 1)
	return [3]byte{10, 77, octet}
}

// SSTPAddresses returns the local gateway address, the remote pool and the
// per-client address for an SSTP inbound.
func SSTPAddresses(inboundID, clientID int64) (local, pool, client string) {
	p := SSTPServerPrefix(inboundID)
	local = fmt.Sprintf("%d.%d.%d.1", p[0], p[1], p[2])
	pool = fmt.Sprintf("%d.%d.%d.0/24", p[0], p[1], p[2])
	client = fmt.Sprintf("%d.%d.%d.%d", p[0], p[1], p[2], WGClientHost(clientID))
	return local, pool, client
}
