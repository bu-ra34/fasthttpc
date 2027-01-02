import hashlib
import hmac
import io
import os
from typing import Callable

                                                                              
                                                                             
                                                                          
                                                                            
                                                                       
if "CRYPTOGRAPHY_OPENSSL_NO_LEGACY" not in os.environ:
    os.environ["CRYPTOGRAPHY_OPENSSL_NO_LEGACY"] = "1"

                                                                            
                                                                        
                                                                             
                                                                     
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.asymmetric import x25519 as _ossl_x25519
    from cryptography.hazmat.primitives import serialization as _ossl_ser
    from cryptography.exceptions import InvalidTag as _InvalidTag
except ImportError as _import_err:
    raise ImportError(
        "fasthttpc REQUIRES the 'cryptography' package (for AEAD, X25519 and certificate "
        "signature verification). The pure Python fallback was removed. "
        "Install: `pip install --upgrade cryptography`. "
        f"Original error: {_import_err!r}"
    ) from _import_err


# Tek adımlı hmac.digest, hmac.new(...).digest()'ten birkaç kat hızlıdır ama özet adını ister.
_HASH_NAMES = {hashlib.sha256: ("sha256", 32), hashlib.sha384: ("sha384", 48)}


def _hmac(key: bytes, msg: bytes, hash_alg) -> bytes:
    known = _HASH_NAMES.get(hash_alg)
    return hmac.digest(key, msg, known[0]) if known else hmac.new(key, msg, hash_alg).digest()


def _hash_len(hash_alg) -> int:
    known = _HASH_NAMES.get(hash_alg)
    return known[1] if known else hash_alg().digest_size


def _open_into(aead) -> "Callable[[bytes, memoryview, memoryview, memoryview], int] | None":
    """``(nonce, ct||tag, aad, hedef)``: çözülen veriyi doğrudan hedefe yazar (cryptography 47+; eskisinde
    ``None``). Tag tutmazsa ``ValueError``; o durumda hedefin içeriği kullanılmaz."""
    decrypt_into = getattr(aead, "decrypt_into", None)
    if decrypt_into is None:
        return None

    def open_into(nonce: bytes, ciphertext_and_tag: memoryview, aad: memoryview, out: memoryview) -> int:
        try:
            return decrypt_into(nonce, ciphertext_and_tag, aad, out)
        except _InvalidTag as e:
            raise ValueError("AEAD authentication tag mismatch.") from e
    return open_into


_MAX_PLAINTEXT, _MAX_CIPHERTEXT, _MAX_SEQ = 2 ** 14, 2 ** 14 + 256, 2 ** 64 - 1     # RFC 8446 §5


def open_records(src: memoryview, r: int, w: int,
                 open_into: "Callable[[bytes, memoryview, memoryview, memoryview], int]",
                 iv: bytes, seq: int, dst: memoryview, pos: int, end: int) -> "tuple[int, int, int]":
    """``src[r:w]``'deki tam, dolgusuz TLS 1.3 uygulama verisi kayıtlarını ``dst[pos:end]``'e art arda
    çözer; yeni ``(r, seq, pos)``. Senkron ve async yolun ortak sıcak döngüsü.

    Kayıt yarımsa, başka türdense, doğrulanmazsa ya da ``end``'i aşacaksa onu tüketmeden durur:
    hatayı ya da özel işlemi kayıtları tek tek çözen olağan yol yapar.

    Her kaydın içerik türü baytı da yazılır (sonraki kayıt üstüne yazar): ``dst[end]`` da
    yazılabilir olmalı. ``pos``'tan sonrası çöptür, doğrulanmamış kayıt artığı bile olabilir."""
    base, size_iv = int.from_bytes(iv, "big"), len(iv)
    while w - r >= 5:
        size = (src[r + 3] << 8) | src[r + 4]
        stop, last = r + 5 + size, pos + size - 17
        if stop > w or src[r] != 23 or last > end or not 17 < size <= _MAX_CIPHERTEXT or seq > _MAX_SEQ:
            break
        try:
            open_into((base ^ seq).to_bytes(size_iv, "big"), src[r + 5:stop], src[r:r + 5], dst[pos:last + 1])
        except ValueError:
            break
        if dst[last] != 23 or size - 17 > _MAX_PLAINTEXT:
            break
        pos, r, seq = last, stop, seq + 1
    return r, seq, pos


class BodyBuffer:
    """Uzunluğu bilinen büyük gövdenin yazıldığı ``BytesIO``; kayıtlar doğrudan belleğine çözülür.

    Yer, veri geldikçe açılır: bildirilen uzunluk kadar bellek baştan ayrılmaz."""

    __slots__ = ("out", "start", "pos", "goal", "cap")

    def __init__(self, out: "io.BytesIO", need: int):
        self.out = out
        self.start = self.pos = self.cap = out.tell()
        self.goal = self.pos + need

    def fill(self, opener: "Callable[[memoryview, int, int], int]") -> bool:
        """``opener(dst, pos, end)`` (yeni ``pos``) ile çözer; ilerlediyse ``True``."""
        before = self.pos
        while self.pos < self.goal:
            if self.cap - self.pos <= _MAX_PLAINTEXT and self.cap <= self.goal:
                self.out.seek(self.cap)
                self.cap += self.out.write(_ZEROS[:self.goal + 1 - self.cap])
            with self.out.getbuffer() as dst:
                new = opener(dst, self.pos, min(self.goal, self.cap - 1))
            if new == self.pos:
                break
            self.pos = new
        return self.pos != before

    def finish(self) -> int:
        """Fazla yeri geri verir; eklenen bayt sayısı."""
        self.out.truncate(self.pos)
        self.out.seek(self.pos)
        return self.pos - self.start


_ZEROS = bytes(262144)


class FastAESGCM:
    """OpenSSL (AES-NI) tabanlı AES-GCM. encrypt_gcm/decrypt_gcm arayüzü."""
    def __init__(self, key: bytes):
        self._aead = AESGCM(key)
        self.open_into = _open_into(self._aead)

    def encrypt_gcm(self, iv: bytes, plaintext: bytes, aad: bytes = b'') -> tuple:
        out = self._aead.encrypt(iv, plaintext, aad)
        return out[:-16], out[-16:]

    def decrypt_gcm(self, iv: bytes, ciphertext: bytes, aad: bytes, auth_tag: bytes) -> bytes:
        try:
            return self._aead.decrypt(iv, ciphertext + auth_tag, aad)
        except _InvalidTag as e:
            raise ValueError(
                "GCM authentication tag mismatch: data may be corrupted or modified (possible MITM/tampering)."
            ) from e

    # Record katmanının sıcak yolu: ct||tag tek parça (bölüp yeniden birleştirmek iki
    # gereksiz kopya demekti). Doğrulama aynıdır: tag tutmazsa ValueError.
    def seal(self, iv: bytes, plaintext: bytes, aad: bytes = b'') -> bytes:
        """ciphertext || tag (16 bayt) döner."""
        return self._aead.encrypt(iv, plaintext, aad)

    def open(self, iv: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes:
        """ciphertext || tag'i doğrular ve çözer; tag tutmazsa ValueError."""
        try:
            return self._aead.decrypt(iv, ciphertext_and_tag, aad)
        except _InvalidTag as e:
            raise ValueError(
                "GCM authentication tag mismatch: data may be corrupted or modified (possible MITM/tampering)."
            ) from e


class FastChaCha20Poly1305:
    """OpenSSL tabanlı ChaCha20-Poly1305. encrypt_aead/decrypt_aead arayüzü."""
    def __init__(self, key: bytes):
        self._aead = ChaCha20Poly1305(key)
        self.open_into = _open_into(self._aead)

    def encrypt_aead(self, nonce: bytes, plaintext: bytes, aad: bytes = b'') -> tuple:
        out = self._aead.encrypt(nonce, plaintext, aad)
        return out[:-16], out[-16:]

    def decrypt_aead(self, nonce: bytes, ciphertext: bytes, aad: bytes, auth_tag: bytes) -> bytes:
        try:
            return self._aead.decrypt(nonce, ciphertext + auth_tag, aad)
        except _InvalidTag as e:
            raise ValueError(
                "Poly1305 authentication tag mismatch: data may be corrupted or modified (possible MITM/tampering)."
            ) from e

    def seal(self, nonce: bytes, plaintext: bytes, aad: bytes = b'') -> bytes:
        """ciphertext || tag (16 bayt) döner."""
        return self._aead.encrypt(nonce, plaintext, aad)

    def open(self, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes:
        """ciphertext || tag'i doğrular ve çözer; tag tutmazsa ValueError."""
        try:
            return self._aead.decrypt(nonce, ciphertext_and_tag, aad)
        except _InvalidTag as e:
            raise ValueError(
                "Poly1305 authentication tag mismatch: data may be corrupted or modified (possible MITM/tampering)."
            ) from e


class PureCryptoEngine:
    
                                       
    @classmethod
    def prf_tls12(cls, secret: bytes, label: bytes, seed: bytes, length: int) -> bytes:
        def p_hash(s, d, l):
            a = d; out = b''
            while len(out) < l:
                a = hmac.new(s, a, hashlib.sha256).digest()
                out += hmac.new(s, a + d, hashlib.sha256).digest()
            return out[:l]
        return p_hash(secret, label + seed, length)

    @classmethod
    def derive_tls12_keys(cls, pre_master_secret: bytes, client_random: bytes, server_random: bytes):
        master_secret = cls.prf_tls12(pre_master_secret, b"master secret", client_random + server_random, 48)
        key_block = cls.prf_tls12(master_secret, b"key expansion", server_random + client_random, 40)
        return master_secret, key_block[0:16], key_block[32:36], key_block[16:32], key_block[36:40]

    @classmethod
    def generate_tls12_finished(cls, master_secret: bytes, handshake_messages: bytes, is_client=True) -> bytes:
        label = b"client finished" if is_client else b"server finished"
        return cls.prf_tls12(master_secret, label, hashlib.sha256(handshake_messages).digest(), 12)

                                        
    @classmethod
    def hkdf_extract(cls, salt: bytes, input_key_material: bytes, hash_alg=hashlib.sha256) -> bytes:
        if not salt:
            salt = b"\x00" * hash_alg().digest_size
        return _hmac(salt, input_key_material, hash_alg)

    @classmethod
    def hkdf_expand(cls, prk: bytes, info: bytes, length: int, hash_alg=hashlib.sha256) -> bytes:
        hash_len = _hash_len(hash_alg)
        if length > 255 * hash_len:
            raise ValueError(f"HKDF-Expand can produce at most {255 * hash_len} bytes.")
        t = b""
        okm = b""
        i = 1
        while len(okm) < length:
            t = _hmac(prk, t + info + bytes([i]), hash_alg)
            okm += t
            i += 1
        return okm[:length]

    @staticmethod
    def tls13_hkdf_expand_label(
        secret: bytes, label: str, context: bytes, length: int, hash_alg=hashlib.sha256
    ) -> bytes:
        """RFC 8446 §7.1 HKDF-Expand-Label.

        hash_alg, müzakere edilen cipher suite'in hash'i olmalıdır:
        TLS_AES_128_GCM_SHA256 / TLS_CHACHA20_POLY1305_SHA256 -> SHA-256,
        TLS_AES_256_GCM_SHA384 -> SHA-384. Sabit SHA-256 kullanmak
        SHA-384 suite'lerinde sessizce YANLIŞ anahtar üretir.
        """
        full_label = b"tls13 " + label.encode("ascii")
        hkdf_label = (
            length.to_bytes(2, "big")
            + len(full_label).to_bytes(1, "big")
            + full_label
            + len(context).to_bytes(1, "big")
            + context
        )
        return PureCryptoEngine.hkdf_expand(secret, hkdf_label, length, hash_alg=hash_alg)

    @classmethod
    def x25519(cls, k_bytes: bytes, u_bytes: bytes) -> bytes:
        """OpenSSL (cryptography) tabanlı X25519 — 32 byte, little-endian."""
        if u_bytes == (9).to_bytes(32, 'little'):
            priv = _ossl_x25519.X25519PrivateKey.from_private_bytes(k_bytes)
            return priv.public_key().public_bytes(
                encoding=_ossl_ser.Encoding.Raw, format=_ossl_ser.PublicFormat.Raw,
            )
        priv = _ossl_x25519.X25519PrivateKey.from_private_bytes(k_bytes)
        peer_pub = _ossl_x25519.X25519PublicKey.from_public_bytes(u_bytes)
        return priv.exchange(peer_pub)

    @classmethod
    def generate_keypair(cls):
        priv = os.urandom(32)
        return priv, cls.x25519(priv, (9).to_bytes(32, 'little'))

    @classmethod
    def derive_tls13_keys(cls, shared_secret: bytes, handshake_hash: bytes, key_len: int,
                          hash_alg=hashlib.sha256):
        """Handshake trafik anahtarlarını türetir.

        Döner: (handshake_secret, c_key, c_iv, s_key, s_iv, c_hts, s_hts)
        s_hts, sunucunun Finished mesajını doğrulamak için gereklidir.
        """
        hash_len = _hash_len(hash_alg)
        empty_hash = hash_alg(b"").digest()

        early_secret = cls.hkdf_extract(b"\x00" * hash_len, b"\x00" * hash_len, hash_alg=hash_alg)
        derived_early = cls.tls13_hkdf_expand_label(
            early_secret, "derived", empty_hash, hash_len, hash_alg=hash_alg
        )
        hs_secret = cls.hkdf_extract(derived_early, shared_secret, hash_alg=hash_alg)

        c_hts = cls.tls13_hkdf_expand_label(hs_secret, "c hs traffic", handshake_hash, hash_len, hash_alg=hash_alg)
        s_hts = cls.tls13_hkdf_expand_label(hs_secret, "s hs traffic", handshake_hash, hash_len, hash_alg=hash_alg)

        c_key = cls.tls13_hkdf_expand_label(c_hts, "key", b"", key_len, hash_alg=hash_alg)
        c_iv  = cls.tls13_hkdf_expand_label(c_hts, "iv",  b"", 12,      hash_alg=hash_alg)
        s_key = cls.tls13_hkdf_expand_label(s_hts, "key", b"", key_len, hash_alg=hash_alg)
        s_iv  = cls.tls13_hkdf_expand_label(s_hts, "iv",  b"", 12,      hash_alg=hash_alg)

        return hs_secret, c_key, c_iv, s_key, s_iv, c_hts, s_hts

    @classmethod
    def derive_application_keys(cls, hs_secret: bytes, transcript_hash: bytes, key_len: int,
                                hash_alg=hashlib.sha256):
        """Application trafik anahtarlarını türetir.

        Döner: (c_key, c_iv, s_key, s_iv, c_ats, s_ats)
        c_ats/s_ats (application traffic secret) KeyUpdate (RFC 8446 §7.2)
        için saklanmalıdır.
        """
        hash_len = _hash_len(hash_alg)
        empty_hash = hash_alg(b"").digest()

        derived_hs = cls.tls13_hkdf_expand_label(
            hs_secret, "derived", empty_hash, hash_len, hash_alg=hash_alg
        )
        master_secret = cls.hkdf_extract(derived_hs, b"\x00" * hash_len, hash_alg=hash_alg)

        c_ats = cls.tls13_hkdf_expand_label(master_secret, "c ap traffic", transcript_hash, hash_len, hash_alg=hash_alg)
        s_ats = cls.tls13_hkdf_expand_label(master_secret, "s ap traffic", transcript_hash, hash_len, hash_alg=hash_alg)

        c_key = cls.tls13_hkdf_expand_label(c_ats, "key", b"", key_len, hash_alg=hash_alg)
        c_iv  = cls.tls13_hkdf_expand_label(c_ats, "iv",  b"", 12,      hash_alg=hash_alg)
        s_key = cls.tls13_hkdf_expand_label(s_ats, "key", b"", key_len, hash_alg=hash_alg)
        s_iv  = cls.tls13_hkdf_expand_label(s_ats, "iv",  b"", 12,      hash_alg=hash_alg)

        return c_key, c_iv, s_key, s_iv, c_ats, s_ats
