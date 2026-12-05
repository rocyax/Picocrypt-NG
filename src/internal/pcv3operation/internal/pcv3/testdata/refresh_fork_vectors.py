"""Refresh the fork's public Paranoid record/normal KATs with independent libraries.
Run with the dependencies listed in d1/reference/generate.py. Standard cases remain frozen.
"""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'd1/reference'))
from generate import D, F, PARANOID, expand, extract, kdf, mac, rs, u16, u32, wrap


def save_manifest(path, rows):
    path.write_bytes((json.dumps(rows, indent=2) + '\n').encode())


def records():
    base = ROOT / 'records'
    path = base / 'manifest.json'
    manifest = json.loads(path.read_bytes())
    for f in manifest['cases']:
        if 'paranoid' not in f['name']:
            continue
        f['suite'] = PARANOID
        core_path = base / f['core_file']
        core = bytearray(core_path.read_bytes())
        core[8:10] = u16(PARANOID)
        core_path.write_bytes(core)
        commitment = hashlib.sha3_256(D + b'core\0' + core).digest()
        keys = hashlib.shake_256(('TEST ONLY fork records/' + f['name']).encode()).digest(128)
        (base / f['keys_file']).write_bytes(keys)
        for r in f['records']:
            size = r['plaintext_length']
            start = r['index'] * 1048576
            data = bytes((i*f['pattern_mul']+f['pattern_add']) % 256 for i in range(start, start+size))
            ct = wrap(data, keys[:32], bytes.fromhex(r['nonce_hex']), keys[32:96], bytes.fromhex(r['serpent_iv_hex']))
            tag = mac(keys[96:], D + b'record\0', commitment, bytes.fromhex(r['descriptor_decoded_hex']), ct)
            r['ciphertext_sha256'] = hashlib.sha256(ct).hexdigest()
            r['tag_hex'] = tag.hex()
            if r['ciphertext_file']:
                (base/r['ciphertext_file']).write_bytes(ct)
            if r['tag_file']:
                (base/r['tag_file']).write_bytes(tag)
            if r.get('body_file'):
                body = ct + tag
                (base/r['body_file']).write_bytes(rs(body + bytes(-len(body) % 128), 128, 136))
    save_manifest(path, manifest)


def normal():
    base = ROOT/'normal'
    path = base/'manifest.json'
    manifest = json.loads(path.read_bytes())
    f, = (case for case in manifest['fixtures'] if case['suite'] == 'paranoid1')
    password = (base/f['password']['file']).read_bytes()
    digests = sorted(hashlib.sha3_512(F + b'keyfile\0' + (base/k['file']).read_bytes()).digest() for k in f['keyfiles'])
    transcript = bytes([1,3,2,0]) + u32(len(password)) + password + u16(len(digests)) + b''.join(digests)
    normal_input = hashlib.sha3_512(F + b'credential/normal\0' + transcript).digest()
    # Reuse public nonces, salt, framing, and core fields from the original fixture.
    volume = base/f['volume']['file']
    raw = volume.read_bytes()
    def initial_lanes(offset):
        return b''.join(raw[p:p+64] for p in range(offset,offset+768,192))
    primary = initial_lanes(16)
    backup = initial_lanes(len(raw)-1008)
    core = bytearray(primary[:96])
    core[8:10] = u16(PARANOID)
    root = kdf(normal_input, primary[104:120])
    f['credential_root_hex'] = root.hex()
    volume_key = bytes(range(0xa0,0xe0))
    cp = extract(root, core[16:48])
    vp = extract(volume_key, core[16:48])
    keys = f['keys']
    keys['volume_key_hex'] = volume_key.hex()
    def sub(prk, label, field, role=255):
        result = expand(prk, label, role)
        keys[field+'_hex'] = result.hex()
        return result
    def capsule(template, role, name):
        prefix = template[96:160]
        x = sub(cp, 'credential/wrap/xchacha20', name+'_wrap_xchacha20', role)
        w = sub(cp, 'credential/wrap/aes256-derive', name+'_wrap_serpent', role)
        prefix += wrap(volume_key, x, template[120:144], w, template[144:160])
        replica = mac(sub(vp,'volume/replica/mac',name+'_replica_mac',role),D+b'replica\0',core,prefix)
        tag = mac(sub(cp,'credential/wrap/mac',name+'_wrap_mac',role),D+b'wrap\0',core,prefix,replica)
        decoded = core + prefix + replica + tag
        return rs(decoded[:256],64,192) + rs(decoded[256:],96,192)
    front, tail = capsule(primary,0,'primary'), capsule(backup,1,'backup')
    commitment = hashlib.sha3_256(D+b'core\0'+core).digest()
    comment = bytes.fromhex(f['comment_hex'])
    metadata = b'PCVM' + u16(1) + u16(1) + u32(len(comment)) + bytes(4) + comment
    metadata += mac(sub(vp,'volume/metadata/mac','metadata_mac'),D+b'metadata\0',commitment,metadata)
    metadata = rs(metadata + bytes(-len(metadata)%128),128,136)
    plaintext = (base/f['plaintext']['file']).read_bytes()
    stream = wrap(plaintext,sub(vp,'volume/payload/xchacha20','payload_xchacha20'),core[68:84]+bytes(8),sub(vp,'volume/payload/aes256-derive','payload_serpent'),core[84:92]+bytes(8))
    mk = sub(vp,'volume/payload/mac','payload_mac')
    recs = b''
    for index,data in enumerate([stream,b'']):
        desc = index.to_bytes(8,'big') + u32(len(data)) + bytes([index,0,0,0])
        body = data + mac(mk,D+b'record\0',commitment,desc,data)
        recs += rs(desc,16,48) + rs(body+bytes(-len(body)%128),128,136)
    out = core[:16]+front+metadata+recs+tail+raw[-48:]
    volume.write_bytes(out)
    f['volume']['size'] = len(out)
    old = f['volume']['sha256']
    f['volume']['sha256'] = hashlib.sha256(out).hexdigest()
    readme = base/'README.md'
    readme.write_bytes(readme.read_bytes().replace(old.encode(),f['volume']['sha256'].encode()))
    save_manifest(path, manifest)


if __name__ == '__main__':
    records()
    normal()
