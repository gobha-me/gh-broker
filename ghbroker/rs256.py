"""Minimal RS256 (RSASSA-PKCS1-v1_5 + SHA-256) JWT signer, stdlib only, so the in-cluster
detector needs no pip install (NetworkPolicy allows api.github.com only).
Accepts PKCS#1 ('BEGIN RSA PRIVATE KEY', GitHub's App key format) and unencrypted PKCS#8.
Not constant-time; acceptable here (local signing, short-lived JWTs, no remote timing oracle)."""
import base64, hashlib, json, re

_DIGESTINFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")


def _read(b, i):
    tag = b[i]; i += 1
    ln = b[i]; i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big"); i += n
    if i + ln > len(b):
        raise ValueError("truncated DER")
    return tag, b[i:i + ln], i + ln


def _items(b):
    out, i = [], 0
    while i < len(b):
        t, v, i = _read(b, i)
        out.append((t, v))
    return out


class RSAKey:
    __slots__ = ("n", "e", "d")

    def __init__(self, n, e, d):
        self.n, self.e, self.d = n, e, d

    def __repr__(self):  # never show key material
        return "<RSAKey %d-bit>" % self.n.bit_length()


def load_private_key(pem):
    if isinstance(pem, bytes):
        pem = pem.decode("ascii")
    m = re.search(r"-----BEGIN (RSA )?PRIVATE KEY-----(.*?)-----END (?:RSA )?PRIVATE KEY-----", pem, re.S)
    if not m:
        raise ValueError("no unencrypted RSA private key PEM block found")
    der = base64.b64decode("".join(m.group(2).split()))
    t, body, _ = _read(der, 0)
    items = _items(body)
    if not m.group(1):  # PKCS#8: version, AlgorithmIdentifier, OCTET STRING(PKCS#1)
        if len(items) < 3 or items[2][0] != 0x04:
            raise ValueError("unsupported PKCS#8 structure")
        t, body, _ = _read(items[2][1], 0)
        items = _items(body)
    ints = [int.from_bytes(v, "big") for tag, v in items if tag == 0x02]
    if len(ints) < 4:
        raise ValueError("bad PKCS#1 key")
    return RSAKey(ints[1], ints[2], ints[3])


def sign(key, data):
    k = (key.n.bit_length() + 7) // 8
    t = _DIGESTINFO_SHA256 + hashlib.sha256(data).digest()
    if k < len(t) + 11:
        raise ValueError("key too short")
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    m = int.from_bytes(em, "big")
    s = pow(m, key.d, key.n)
    if pow(s, key.e, key.n) != m:  # fault check
        raise ValueError("RSA signature self-check failed")
    return s.to_bytes(k, "big")


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def app_jwt(app_id, key, now):
    """GitHub App JWT: iat 60 s in the past (clock drift), exp 9 min ahead (max 10)."""
    h = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = _b64(json.dumps({"iat": int(now) - 60, "exp": int(now) + 540, "iss": str(app_id)}, separators=(",", ":")).encode())
    si = (h + "." + p).encode()
    return h + "." + p + "." + _b64(sign(key, si))
