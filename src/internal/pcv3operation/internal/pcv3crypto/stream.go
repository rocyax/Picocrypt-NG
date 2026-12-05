// Package pcv3crypto implements the private PCV3 stream primitives.
package pcv3crypto

import (
	"Picocrypt-NG/internal/secret"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha3"
	"errors"

	"golang.org/x/crypto/chacha20"
)

const (
	pcv3StreamKeySize    = 32
	pcv3XChaChaNonceSize = 24
	wideKeySize          = 64
)

// ErrPCV3StreamShape reports an invalid caller-owned buffer, key, nonce, or IV
// shape. The fixed error deliberately does not disclose supplied material.
var ErrPCV3StreamShape = errors.New("crypto: invalid PCV3 stream shape")

// PCV3UnwrapStandard1 applies the schema-1 Standard reader transform with a
// fresh counter-zero XChaCha20 instance. Source and destination must have equal
// lengths. Exact in-place and partial overlap are both supported.
func PCV3UnwrapStandard1(destination, source, key, nonce []byte) error {
	return pcv3XChaCha20(destination, source, key, nonce)
}

// PCV3WrapStandard1 applies the schema-1 Standard writer transform. XChaCha20
// is symmetric, so it deliberately shares the exact counter-zero primitive
// and overlap contract with PCV3UnwrapStandard1.
func PCV3WrapStandard1(destination, source, key, nonce []byte) error {
	return pcv3XChaCha20(destination, source, key, nonce)
}

func pcv3XChaCha20(destination, source, key, nonce []byte) error {
	if len(destination) != len(source) || len(key) != pcv3StreamKeySize || len(nonce) != pcv3XChaChaNonceSize {
		return ErrPCV3StreamShape
	}
	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return ErrPCV3StreamShape
	}
	// copy handles partial overlap. Construct the cipher first because key or
	// nonce storage may alias destination; then only exact overlap reaches it.
	copy(destination, source)
	stream.XORKeyStream(destination, destination)
	return nil
}

// The fork's Paranoid transform XORs two separately keyed streams. Each
// record and each replica has its own authenticated nonce/IV tuple. Copy only
// after constructing the streams, since even key material may alias output.
func paranoidStream(dst, src, xKey, nonce, wideKey, iv []byte) error {
	if len(dst) != len(src) || len(xKey) != 32 || len(nonce) != 24 || len(wideKey) != wideKeySize || len(iv) != aes.BlockSize {
		return ErrPCV3StreamShape
	}
	aesKey, err := hkdf.Expand(sha3.New512, wideKey, "Picocrypt NG Paranoid/v1/AES-256-CTR", 32)
	if err != nil {
		return err
	}
	defer secret.SecureZero(aesKey)
	a, err := aes.NewCipher(aesKey)
	if err != nil {
		return err
	}
	x, err := chacha20.NewUnauthenticatedCipher(xKey, nonce)
	if err != nil {
		return err
	}
	aesCTR := cipher.NewCTR(a, iv)
	copy(dst, src)
	aesCTR.XORKeyStream(dst, dst)
	x.XORKeyStream(dst, dst)
	return nil
}

func PCV3UnwrapParanoid1(dst, src, xKey, nonce, wideKey, iv []byte) error {
	return paranoidStream(dst, src, xKey, nonce, wideKey, iv)
}

func PCV3WrapParanoid1(dst, src, xKey, nonce, wideKey, iv []byte) error {
	return paranoidStream(dst, src, xKey, nonce, wideKey, iv)
}
