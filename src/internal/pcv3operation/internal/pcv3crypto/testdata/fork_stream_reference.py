"""Generate fork stream KATs independently with PyCryptodome."""
import hashlib
import hmac
from Crypto.Cipher import AES, ChaCha20


def vector(length):
    wide_key = bytes(range(0x90, 0xd0))
    nonce = bytes(range(0x70, 0x88))
    iv = bytes(range(0xb0, 0xc0))
    def expand(label):
        return hmac.digest(wide_key, b'Picocrypt NG Paranoid/v1/' + label + b'\x01', 'sha3_512')
    aes = AES.new(expand(b'AES-256-CTR')[:32], AES.MODE_CTR, nonce=b'', initial_value=iv)
    x = ChaCha20.new(key=bytes(range(0x50, 0x70)), nonce=nonce)
    plain = bytes((0x80+i) % 256 for i in range(length))
    return x.encrypt(aes.encrypt(plain))


if __name__ == '__main__':
    print(vector(32).hex())
    print(hashlib.sha256(vector(1025)).hexdigest())
