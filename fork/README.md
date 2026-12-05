# Picocrypt NG Paranoid

This fork changes the Paranoid mode used to create native PCV3 volumes. Select **Paranoid mode** in the desktop app or pass `--paranoid` to `encrypt`. The application name alone does not select the mode. For D1 add `--deniability` on creation and `--pcv3-format=d1` when opening the file.

## Security and compatibility

The upstream Normal Paranoid suite at `680acb76` had a 32-byte Argon2id root, a random 32-byte volume key, and two 256-bit stream keys derived from the schedule. Exhaustive search of the volume key alone bounded confidentiality at 256 bits even with ideal credentials.

The fork Normal Paranoid suite uses ID `0x8002`. Its credential root and independently sampled volume key are both 64 bytes. The schedule uses HKDF-SHA3-512 with separate contexts for credential wrapping, the front and backup replicas, payload protection and authentication. The Paranoid keyfile transcript incorporates 64-byte digests. Passwords still contribute only the entropy of the actual password. A uniformly random 64-byte secret keyfile provides a 512-bit input space. Keep a separate recoverable copy of your credential.

Both credential wrapping and payload records XOR two separately keyed streams, XChaCha20 and AES-256-CTR. The schedule provides a 32-byte XChaCha20 key and a 64-byte AES derivation key. HKDF-Expand-SHA3-512 derives the 32-byte AES key with the label `Picocrypt NG Paranoid/v1/AES-256-CTR`. Each record uses its own nonce and counter range. Ordinary reads authenticate ciphertext before releasing plaintext.

The design target is a wider **classical confidentiality key-search space**. The combined construction has no independent security proof or audit. Record and capsule MAC keys are 256 bits, even where the tag has 512 bits. Hash collision resistance, authenticating a file, searching a password and recovering a randomly generated volume key have different bounds. A 512-bit input or key does not establish a 512-bit security level for the whole system.

D1 in this fork uses 384-byte bootstraps with separate 64-byte outer and inner roots. Its hidden Paranoid profile is `0x8102`. The D1 envelope changes for both choices of cipher suite. Keep the matching application for existing D1 volumes. Use the previous fork executable for volumes created with suite `0x8001` or hidden profile `0x8101`. For upstream Normal Paranoid volumes use the original application. Decrypt, check the plaintext, then re-encrypt a separate copy to migrate. Upstream legacy v1/v2 recovery code still includes Serpent.

## Windows build and local validation

Run from the repository root in PowerShell 7 on Windows x64. The script uses the Go version from `src/go.mod` and accepts `-MinGWBin` if your x64 GCC/windres tools live elsewhere.

```powershell
./fork/build-windows.ps1
```

The unsigned GUI, CLI and SHA-256 manifest are written to `build/windows-amd64/`. For a round trip, first copy both the executable and a disposable input to a writable NTFS directory. Run the following there and enter your test password when prompted.

```powershell
.\Picocrypt-NG-Paranoid-cli.exe encrypt .\sample.bin --paranoid -o .\sample.pcv
.\Picocrypt-NG-Paranoid-cli.exe decrypt .\sample.pcv --pcv3-factors=password -o .\restored.bin
Get-FileHash .\sample.bin, .\restored.bin
```

## Keeping the fork current

`origin` points to `rocyax/Picocrypt-NG`. `upstream` points to `Picocrypt-NG/Picocrypt-NG`. The local `main` follows `upstream/main` and the fork work lives on `paranoid`. Preserve your reviewed fork changes as commits on `paranoid` before integrating updates. Save unrelated local changes separately first. Do not reset the feature branch to `upstream/main` or use a force push.

On a clean working tree, fetch and inspect incoming work, then merge it on a temporary branch so `paranoid` remains usable until verification passes.

```powershell
git fetch --no-tags upstream main
git log --oneline paranoid..upstream/main
git switch -c integrate-upstream paranoid
git merge upstream/main
```

Resolve changes to wire IDs, bootstraps, offsets, the key schedule and authentication against the fork vectors. Rebuild using the command above, run `go test -p 1 -tags migrated_fynedo ./...` from `src`, and verify a **previously saved fork volume** as well as a newly encrypted one. After verification, run `git switch paranoid` and `git merge --ff-only integrate-upstream`. Delete the temporary branch after integration before using the same name again. Push `paranoid` to `origin` when ready. This procedure is manual and keeps upstream updates reviewable.
