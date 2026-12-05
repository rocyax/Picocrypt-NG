// Picocrypt NG Paranoid v3.1
// Copyright (c) Picocrypt NG developers
// Released under GPL-3.0-only
// https://github.com/rocyax/Picocrypt-NG
//
// Picocrypt NG Paranoid encrypts files using:
//   - Argon2id for password-based key derivation (memory-hard, GPU-resistant)
//   - XChaCha20 for symmetric encryption
//   - BLAKE2b-512 for message authentication (or HMAC-SHA3 in paranoid mode)
//   - AES-256 + XChaCha20 in Paranoid mode
//   - Reed-Solomon error correction for data recovery
//   - Plausible deniability through nested encryption
//
// The upstream Picocrypt revision 7e403a2 was audited in 2024.
//
// Build modes:
//   - Default build: GUI + CLI (requires graphics libraries)
//   - CLI-only build: go build -tags cli (no graphics dependencies)

package main

import "Picocrypt-NG/internal/processsecurity"

// version is the application version displayed in About and CLI version output.
const version = "v3.1"

func main() {
	run(processsecurity.RestrictDumps())
}
