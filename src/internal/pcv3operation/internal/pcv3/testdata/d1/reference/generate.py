# /// script
# requires-python = ">=3.11"
# dependencies = ["argon2-cffi==25.1.0", "pycryptodome==3.23.0", "zfec==1.6.0.0"]
# ///
"""TEST ONLY independent PCV3 Normal and D1C encoder.

No Picocrypt NG code or existing volume bytes are imported. Three sequential
1-GiB Argon2id calls produce the short fork fixtures and D1C composition
vectors. Identical public credential/salt derivations are cached across suites
and vectors. PyCryptodome supplies AES and XChaCha20.
Run: uv run generate.py OUTPUT_DIRECTORY (directory must not exist).
Deterministic keys/passwords here are public fixtures, never operational keys.
"""

import hashlib
import hmac
import json
import pathlib
import struct
import sys
from functools import cache

from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import AES, ChaCha20
from zfec import Encoder

D = b"Picocrypt-NG/PCV3/"
F = b"Picocrypt-NG-Paranoid/PCV3/"
PARANOID = 0x8002
CHUNK = 1048576


def u16(n):
    return struct.pack(">H", n)


def u32(n):
    return struct.pack(">I", n)


def u64(n):
    return struct.pack(">Q", n)


def literal(label, size):
    return hashlib.shake_256(b"TEST ONLY independent D1/" + label.encode()).digest(size)


def mac(key, *parts, suite=PARANOID):
    data = b"".join(parts)
    if suite == 1:
        return hashlib.blake2b(data, key=key, digest_size=64).digest()
    return hmac.new(key, data, hashlib.sha3_512).digest()


def profile_for(suite):
    return 0x8102 if suite == PARANOID else 0x0101


def extract(secret, salt):
    return hmac.digest(salt, secret, "sha3_512" if len(secret) == 64 else "sha3_256")


def expand(prk, label, role=255, size=32, suite=PARANOID, profile=None):
    info = (
        (F if suite == PARANOID or profile is not None else D)
        + (b"HKDF\0" if profile is None else b"D1C/HKDF\0")
        + u16(3)
        + u16(1)
        + u16(suite if profile is None else profile)
        + bytes([role])
        + u16(len(label))
        + label.encode()
    )
    if label.endswith("/aes256-derive"):
        size = 64
    return hmac.digest(prk, info + b"\x01", "sha3_512" if len(prk)==64 else "sha3_256")[:size]


def wrap(data, xkey, nonce, skey=None, iv=None):
    data = ChaCha20.new(key=xkey, nonce=nonce).encrypt(data)
    if skey is None:
        return data
    def subkey(label):
        return hmac.digest(skey, b"Picocrypt NG Paranoid/v1/" + label + b"\x01", "sha3_512")
    aes = AES.new(subkey(b"AES-256-CTR")[:32], AES.MODE_CTR, nonce=b"", initial_value=iv)
    return aes.encrypt(data)


def rs(data, k, n):
    assert len(data) % k == 0
    codec = Encoder(k, n)
    return b"".join(
        b"".join(codec.encode([bytes([x]) for x in data[i : i + k]]))
        for i in range(0, len(data), k)
    )


@cache
def kdf(value, salt):
    print("Argon2id fixed test profile (distinct credential/salt pair)", flush=True)
    return hash_secret_raw(value, salt, 8, 1048576, 8, 64, Type.ID, version=19)


def make_normal(normal_input, plaintext, suite=PARANOID, inner_root=None, payload_rs=False):
    salt = literal("inner salt", 16)
    volume_id = literal("volume id", 32)
    volume_key = literal("volume key", 64 if suite == PARANOID else 32)
    if inner_root is None:
        credential_root = kdf(normal_input, salt)
    else:
        credential_root = extract(
            inner_root,
            hashlib.sha3_512(F + b"D1C/inner/root\0" + u16(profile_for(suite))).digest(),
        )
        if suite == 1:
            credential_root = credential_root[:32]
    credential_prk = extract(credential_root, volume_id)
    volume_prk = extract(volume_key, volume_id)
    xprefix = literal("inner nonce", 16)
    sprefix = literal("inner iv", 8) if suite == PARANOID else bytes(8)
    flags = (0 if inner_root is None else 2) | int(payload_rs)
    record_count = (len(plaintext) + CHUNK - 1) // CHUNK
    profile_id = (2 if suite == PARANOID else 1) if inner_root is None else 3
    core = b"PCV\0" + u16(3) + u16(1) + u16(suite) + u16(flags) + u32(1112)
    core += (
        volume_id
        + bytes([1, 1, 1, 0])
        + u64(len(plaintext))
        + u64(record_count)
        + xprefix
        + sprefix
        + u32(0)
    )
    assert len(core) == 96
    commitment = hashlib.sha3_256(D + b"core\0" + core).digest()

    def capsule(role):
        nonce, iv = (
            literal(f"inner wrap nonce {role}", 24),
            literal(f"inner wrap iv {role}", 16) if suite == PARANOID else bytes(16),
        )
        encrypted = wrap(
            volume_key,
            expand(credential_prk, "credential/wrap/xchacha20", role, suite=suite),
            nonce,
            expand(credential_prk, "credential/wrap/aes256-derive", role, suite=suite)
            if suite == PARANOID
            else None,
            iv,
        )
        prefix = (
            bytes([role, 3, 1, profile_id])
            + u16(2)
            + b"\0\0"
            + salt
            + nonce
            + iv
            + encrypted
        )
        replica = mac(
            expand(volume_prk, "volume/replica/mac", role, suite=suite),
            D + b"replica\0",
            core,
            prefix,
            suite=suite,
        )
        tag = mac(
            expand(credential_prk, "credential/wrap/mac", role, suite=suite),
            D + b"wrap\0",
            core,
            prefix,
            replica,
            suite=suite,
        )
        decoded = core + prefix + replica + tag
        return rs(decoded[:256],64,192) + rs(decoded[256:],len(decoded)-256,192)

    metadata = b"PCVM" + u16(1) + u16(1) + bytes(8)
    metadata += mac(
        expand(volume_prk, "volume/metadata/mac", suite=suite),
        D + b"metadata\0",
        commitment,
        metadata,
        suite=suite,
    )
    metadata = rs(metadata.ljust(128, b"\0"), 128, 136)
    records = b""
    for index in range(record_count + 1):
        final = index == record_count
        data = plaintext[index * CHUNK : (index + 1) * CHUNK] if not final else b""
        if data:
            data = wrap(
                data,
                expand(volume_prk, "volume/payload/xchacha20", suite=suite),
                xprefix + u64(index),
                expand(volume_prk, "volume/payload/aes256-derive", suite=suite)
                if suite == PARANOID
                else None,
                sprefix + u64(index << 16),
            )
        descriptor = u64(index) + u32(len(data)) + bytes([int(final), 0, 0, 0])
        body = data + mac(
            expand(volume_prk, "volume/payload/mac", suite=suite),
            D + b"record\0",
            commitment,
            descriptor,
            data,
            suite=suite,
        )
        if payload_rs:
            body = rs(body.ljust((len(body) + 127) // 128 * 128, b"\0"), 128, 136)
        records += rs(descriptor, 16, 48) + body
    trailer = rs(b"PCVT" + u16(3) + u16(1) + u32(960) + u16(1) + bytes(2), 16, 48)
    return core[:16] + capsule(0) + metadata + records + capsule(1) + trailer


def make_d1(outer_input, plaintext, suite, payload_rs=False):
    profile = profile_for(suite)
    inner_root = literal("inner credential root", 64)
    inner = make_normal(
        None, plaintext, suite=suite, inner_root=inner_root, payload_rs=payload_rs
    )
    outer_key = literal("outer key", 64)
    outer_prk = extract(
        outer_key, hashlib.sha3_512(F + b"D1C/outer/root\0" + u16(profile)).digest()
    )

    def outer_expand(prk, label, role=255, size=32):
        return expand(prk, label, role=role, size=size, profile=profile)

    clear = b"PCVOUT3\0" + u64(len(inner)) + inner
    body = b""
    full_records = len(clear) // CHUNK
    for index in range(full_records + 1):
        data = clear[index * CHUNK : (index + 1) * CHUNK]
        if data:
            data = wrap(
                data,
                outer_expand(outer_prk, "outer/payload/xchacha20"),
                outer_expand(outer_prk, "outer/payload/xnonce-prefix", size=16)
                + u64(index),
                outer_expand(outer_prk, "outer/payload/aes256-derive") if suite == PARANOID else None,
                outer_expand(outer_prk, "outer/payload/aes256-iv-prefix", size=8)
                + u64(index << 16),
            )
        body += data + mac(
            outer_expand(outer_prk, "outer/payload/mac"),
            D + b"D1C/outer/record\0",
            u16(profile),
            u64(index),
            u32(len(data)),
            bytes([int(index == full_records)]),
            data,
            suite=suite,
        )
    bootstraps = []
    for role in range(2):
        salt, nonce, iv = (
            literal(f"outer salt {role}", 16),
            literal(f"outer nonce {role}", 24),
            literal(f"outer iv {role}", 16),
        )
        prk = extract(kdf(outer_input, salt), salt)
        encrypted = wrap(
            outer_key + u64(len(body)),
            outer_expand(prk, "outer/wrap/xchacha20", role),
            nonce,
            outer_expand(prk, "outer/wrap/aes256-derive", role) if suite == PARANOID else None,
            iv,
        )
        encrypted_inner = wrap(
            inner_root,
            outer_expand(prk, "inner/wrap/xchacha20", role),
            nonce,
            outer_expand(prk, "inner/wrap/aes256-derive", role) if suite == PARANOID else None,
            iv,
        )
        prefix = salt + nonce + iv + encrypted + encrypted_inner
        assert len(prefix) == 192
        replica = mac(
            outer_expand(outer_prk, "outer/replica/mac", role),
            D + b"D1C/replica\0",
            u16(profile),
            bytes([role]),
            prefix,
            suite=suite,
        )
        tag = mac(
            outer_expand(prk, "outer/wrap/mac", role),
            D + b"D1C/outer/wrap\0",
            u16(profile),
            bytes([role]),
            prefix,
            replica,
            suite=suite,
        )
        inner_tag = mac(
            outer_expand(prk, "inner/wrap/mac", role),
            D + b"D1C/inner/wrap\0",
            u16(profile),
            bytes([role]),
            prefix,
            replica,
            suite=suite,
        )
        bootstrap = prefix + replica + tag + inner_tag
        assert len(bootstrap) == 384
        bootstraps.append(bootstrap)
    return bootstraps[0] + body + bootstraps[1]


def main():
    directory = pathlib.Path(sys.argv[1])
    directory.mkdir(parents=True, exist_ok=False)
    password = b"TEST ONLY D1 password"
    factors = [b"TEST ONLY alpha keyfile\n", b"TEST ONLY beta keyfile\n"]
    plaintext = b"Independent PCV3 D1 complete container. TEST ONLY.\n"
    transcript = bytes([1, 3, 1, 0]) + u32(len(password)) + password + u16(2)
    transcript += b"".join(
        hashlib.sha3_512(F + b"keyfile\0" + f).digest() for f in factors
    )
    normal_input = hashlib.sha3_512(F + b"credential/normal\0" + transcript).digest()
    outer_input = hashlib.sha3_512(F + b"D1C/credential/full\0" + transcript).digest()
    normal = make_normal(normal_input, plaintext)
    d1 = make_d1(outer_input, plaintext, suite=PARANOID)
    standard = make_d1(outer_input, plaintext, suite=1)
    files = {
        "normal.pcv": normal,
        "d1.pcv": d1,
        "d1-standard.pcv": standard,
        "plaintext.bin": plaintext,
        "password.bin": password,
        "keyfile-alpha.bin": factors[0],
        "keyfile-beta.bin": factors[1],
    }
    composition = []
    for name, suite, length, payload_rs in [
        ("d1-empty-standard.pcv", 1, 0, False),
        ("d1-exact-mib-paranoid.pcv", PARANOID, 1048576, False),
        ("d1-multi-standard.pcv", 1, 1048641, False),
        ("d1-multi-paranoid.pcv", PARANOID, 1048641, False),
        ("d1-multi-rs-standard.pcv", 1, 1048641, True),
        ("d1-multi-rs-paranoid.pcv", PARANOID, 1048641, True),
        ("d1-outer-exact-standard.pcv", 1, 1046216, False),
    ]:
        source = bytes((index * 29 + 7) % 256 for index in range(length))
        files[name] = make_d1(outer_input, source, suite, payload_rs=payload_rs)
        composition.append(
            {
                "file": name,
                "suite": suite,
                "payload_body_rs": payload_rs,
                "plaintext": {
                    "recipe": "byte((index * 29 + 7) % 256), index starts at zero",
                    "size": length,
                    "sha256": hashlib.sha256(source).hexdigest(),
                },
            }
        )
    # Public deterministic entropy inputs, named independently of writer call order.
    randomness = {
        label: literal(label, size).hex()
        for label, size in [
            ("outer salt 0", 16),
            ("outer salt 1", 16),
            ("outer nonce 0", 24),
            ("outer nonce 1", 24),
            ("outer iv 0", 16),
            ("outer iv 1", 16),
            ("inner salt", 16),
            ("volume id", 32),
            ("volume key", 64),
            ("outer key", 64),
            ("inner credential root", 64),
            ("inner nonce", 16),
            ("inner iv", 8),
            ("inner wrap nonce 0", 24),
            ("inner wrap iv 0", 16),
            ("inner wrap nonce 1", 24),
            ("inner wrap iv 1", 16),
        ]
    }
    files["randomness.json"] = (json.dumps(randomness, indent=2) + "\n").encode()
    manifest = {
        "test_only": True,
        "generator_sha256": hashlib.sha256(
            pathlib.Path(__file__).read_bytes()
        ).hexdigest(),
        "kdf": {
            "algorithm": "Argon2id",
            "version": 19,
            "time": 8,
            "memory_kib": 1048576,
            "parallelism": 8,
            "output_bytes": 64,
        },
        "credential_mode": "password-and-keyfiles",
        "keyfile_mode": "ordered",
        "d1_profiles": {"standard": 0x0101, "paranoid": 0x8102},
        "d1_bootstrap_bytes": 384,
        "composition": composition,
        "files": {},
    }
    for name, content in files.items():
        (directory / name).write_bytes(content)
        manifest["files"][name] = {
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
        }
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
