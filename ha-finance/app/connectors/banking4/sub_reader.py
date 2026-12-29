"""Read-only pure-Python reader for Subsembly Banking4 (.sub) data vaults.

Format specification derived from the MIT-licensed ckesselh/b4 documentation
(docs/format/01-container.md through 04-payments-and-bookings.md).

Security invariants:
- Strictly read-only on in-memory bytes; never modifies a vault file.
- Vault password is used only transiently in memory to unwrap the content key
  and is never logged or persisted.
- Strict allowlist reading: ONLY reads ``AcctsNew`` (or legacy ``Accts``) and
  ``Acct<oid>/Stmt`` (statements). Online-banking credential / contact / outbox
  / settings entries inside the vault are NEVER opened, read, or decrypted.
"""

from __future__ import annotations

import calendar
import hmac
import struct
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal
from typing import Any, Final

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app.connectors.base import ConnectorError

HEADER_SIZE: Final[int] = 512
MAGIC: Final[bytes] = b"SUB\x01"
MAX_KDF_ROUNDS: Final[int] = 10_000_000
MAX_VAULT_BYTES: Final[int] = 64 * 1024 * 1024  # 64 MiB safety cap

_VALID_CLUSTER_SIZES: Final[frozenset[int]] = frozenset(
    {1024, 2048, 4096, 8192, 16384, 32768, 65536}
)
_CIPHER_KEY_LENS: Final[dict[int, int]] = {1: 16, 2: 24, 3: 32}

_PASS_CONSTANT: Final[bytes] = bytes(
    [
        0x90,
        0x3C,
        0x4A,
        0x16,
        0x40,
        0xB4,
        0x43,
        0x81,
        0xB1,
        0x99,
        0x86,
        0x6A,
        0xA4,
        0x51,
        0x6D,
        0x19,
        0x0C,
        0xB0,
        0xDC,
        0xB8,
        0xEF,
        0xA1,
        0x4C,
        0x1A,
        0x97,
        0xCE,
        0x04,
        0x3B,
        0x34,
        0x1A,
        0x34,
        0xCF,
    ]
)

_STATUS_FREE: Final[int] = 0x00
_STATUS_CHAINED: Final[int] = 0x01
_STATUS_END: Final[int] = 0xFF

_DIR_ENTRY_SIZE: Final[int] = 64
_DIR_MAX_NAME_LEN: Final[int] = 54
_FLAG_ENCRYPTED: Final[int] = 0x01
_FLAG_DIRECTORY: Final[int] = 0x02

_CHUNK_SIZE_MASK: Final[int] = 0x3FFF_FFFF
_MORE_CHUNKS_FLAG: Final[int] = 0x8000_0000
_MAX_RECORD_SIZE: Final[int] = 0x4000_0000
_LONG_STR_MARKER: Final[int] = 0xFFFF
_DECIMAL_FLAGS_MASK: Final[int] = 0x80FF_0000
_CODE_WS_CHARS: Final[str] = "\x09\x0a\x0b\x0c\x0d\x20\x85\xa0"

_ACCOUNT_KIND_NAMES: Final[dict[int, str]] = {
    0x00: "none",
    0x01: "bank",
    0x02: "cash",
    0x04: "credit_card",
    0x08: "portfolio",
    0x10: "asset",
    0x20: "paypal",
    0x40: "crypto",
}
_STATEMENT_KINDS_MASK: Final[int] = 0x67  # bank, cash, credit_card, paypal, crypto
_ACCOUNT_KIND_CASH: Final[int] = 0x02
_ACCOUNT_KIND_PAYPAL: Final[int] = 0x20
_ACCOUNT_KIND_CRYPTO: Final[int] = 0x40
_CRYPTO_CURRENCIES: Final[frozenset[str]] = frozenset({"BTC", "ETH", "LTC", "XRP", "BCH", "EOS"})

_SPLIT_MASTER: Final[int] = 0x01
_BATCH_MASTER: Final[int] = 0x10
_BOOKING_STATUS_BOOKED: Final[int] = 0
_BOOKING_STATUS_PENDING: Final[int] = 1


class Banking4Error(ConnectorError):
    """Sanitized Banking4 vault parsing / decryption error."""


class Banking4PasswordError(Banking4Error):
    """Wrong Banking4 vault password (or missing device GUID)."""


# ---------------------------------------------------------------------------
# Pure-Python RIPEMD-160 (Dobbertin, Bosselaers, Preneel 1996)
# Runs once per vault open; avoids OpenSSL 3 legacy-provider failures.
# ---------------------------------------------------------------------------

_RMD_R1: Final[tuple[int, ...]] = (
    0,
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    7,
    4,
    13,
    1,
    10,
    6,
    15,
    3,
    12,
    0,
    9,
    5,
    2,
    14,
    11,
    8,
    3,
    10,
    14,
    4,
    9,
    15,
    8,
    1,
    2,
    7,
    0,
    6,
    13,
    11,
    5,
    12,
    1,
    9,
    11,
    10,
    0,
    8,
    12,
    4,
    13,
    3,
    7,
    15,
    14,
    5,
    6,
    2,
    4,
    0,
    5,
    9,
    7,
    12,
    2,
    10,
    14,
    1,
    3,
    8,
    11,
    6,
    15,
    13,
)
_RMD_R2: Final[tuple[int, ...]] = (
    5,
    14,
    7,
    0,
    9,
    2,
    11,
    4,
    13,
    6,
    15,
    8,
    1,
    10,
    3,
    12,
    6,
    11,
    3,
    7,
    0,
    13,
    5,
    10,
    14,
    15,
    8,
    12,
    4,
    9,
    1,
    2,
    15,
    5,
    1,
    3,
    7,
    14,
    6,
    9,
    11,
    8,
    12,
    2,
    10,
    0,
    4,
    13,
    8,
    6,
    4,
    1,
    3,
    11,
    15,
    0,
    5,
    12,
    2,
    13,
    9,
    7,
    10,
    14,
    12,
    15,
    10,
    4,
    1,
    5,
    8,
    7,
    6,
    2,
    13,
    14,
    0,
    3,
    9,
    11,
)
_RMD_S1: Final[tuple[int, ...]] = (
    11,
    14,
    15,
    12,
    5,
    8,
    7,
    9,
    11,
    13,
    14,
    15,
    6,
    7,
    9,
    8,
    7,
    6,
    8,
    13,
    11,
    9,
    7,
    15,
    7,
    12,
    15,
    9,
    11,
    7,
    13,
    12,
    11,
    13,
    6,
    7,
    14,
    9,
    13,
    15,
    14,
    8,
    13,
    6,
    5,
    12,
    7,
    5,
    11,
    12,
    14,
    15,
    14,
    15,
    9,
    8,
    9,
    14,
    5,
    6,
    8,
    6,
    5,
    12,
    9,
    15,
    5,
    11,
    6,
    8,
    13,
    12,
    5,
    12,
    13,
    14,
    11,
    8,
    5,
    6,
)
_RMD_S2: Final[tuple[int, ...]] = (
    8,
    9,
    9,
    11,
    13,
    15,
    15,
    5,
    7,
    7,
    8,
    11,
    14,
    14,
    12,
    6,
    9,
    13,
    15,
    7,
    12,
    8,
    9,
    11,
    7,
    7,
    12,
    7,
    6,
    15,
    13,
    11,
    9,
    7,
    15,
    11,
    8,
    6,
    6,
    14,
    12,
    13,
    5,
    14,
    13,
    13,
    7,
    5,
    15,
    5,
    8,
    11,
    14,
    14,
    6,
    14,
    6,
    9,
    12,
    9,
    12,
    5,
    15,
    8,
    8,
    5,
    12,
    9,
    12,
    5,
    14,
    6,
    8,
    13,
    6,
    5,
    15,
    13,
    11,
    11,
)
_RMD_K1: Final[tuple[int, ...]] = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_RMD_K2: Final[tuple[int, ...]] = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)


def _rol32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _rmd_f(rnd: int, x: int, y: int, z: int) -> int:
    if rnd == 0:
        return x ^ y ^ z
    if rnd == 1:
        return (x & y) | (~x & z)
    if rnd == 2:
        return (x | ~y) ^ z
    if rnd == 3:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def ripemd160(data: bytes) -> bytes:
    """Compute the 20-byte RIPEMD-160 digest of ``data``."""
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0)
    padded.extend(struct.pack("<Q", bit_len))

    for off in range(0, len(padded), 64):
        x = struct.unpack_from("<16I", padded, off)
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            r = j // 16
            t = (
                _rol32(al + _rmd_f(r, bl, cl, dl) + x[_RMD_R1[j]] + _RMD_K1[r], _RMD_S1[j]) + el
            ) & 0xFFFFFFFF
            al, bl, cl, dl, el = el, t, bl, _rol32(cl, 10), dl
            t = (
                _rol32(ar + _rmd_f(4 - r, br, cr, dr) + x[_RMD_R2[j]] + _RMD_K2[r], _RMD_S2[j]) + er
            ) & 0xFFFFFFFF
            ar, br, cr, dr, er = er, t, br, _rol32(cr, 10), dr
        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def _format_guid(raw: bytes) -> str:
    a, b, c = struct.unpack_from("<IHH", raw, 0)
    d = raw[8:10].hex()
    e = raw[10:16].hex()
    return f"{a:08x}-{b:04x}-{c:04x}-{d}-{e}"


def _parse_guid_text(text: str) -> bytes:
    cleaned = text.strip().lower()
    parts = cleaned.split("-")
    if len(parts) != 5 or [len(p) for p in parts] != [8, 4, 4, 4, 12]:
        raise Banking4Error("Device GUID must have format 01234567-89ab-cdef-0123-456789abcdef")
    try:
        a = int(parts[0], 16)
        b = int(parts[1], 16)
        c = int(parts[2], 16)
        d = bytes.fromhex(parts[3])
        e = bytes.fromhex(parts[4])
    except ValueError as exc:
        raise Banking4Error("Invalid hex characters in Device GUID") from exc
    return struct.pack("<IHH", a, b, c) + d + e


# ---------------------------------------------------------------------------
# Container layer (header, KDF, cluster chains, directories)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Header:
    cluster_size: int
    root_dir_cluster: int
    security_flags: int
    cipher_id: int
    kdf_rounds: int
    salt: bytes
    salt_check: bytes
    file_guid: str
    type_guid: str
    wrapped_key: bytes

    @property
    def is_device_bound(self) -> bool:
        return bool(self.security_flags & 1)


@dataclass(frozen=True, slots=True)
class _DirEntry:
    name: str
    name_bytes: bytes
    size: int
    flags: int
    first_cluster: int

    @property
    def is_dir(self) -> bool:
        return bool(self.flags & _FLAG_DIRECTORY)

    @property
    def is_encrypted(self) -> bool:
        return bool(self.flags & _FLAG_ENCRYPTED)


def _parse_header(raw: bytes) -> _Header:
    if len(raw) < HEADER_SIZE:
        raise Banking4Error("File is too small to be a Banking4 (.sub) vault")
    if raw[:3] != b"SUB":
        raise Banking4Error("Not a Banking4 (.sub) vault file (invalid magic header)")
    if raw[3] != 1:
        raise Banking4Error(f"Unsupported Banking4 vault format version ({raw[3]})")

    raw_cs, _created, root_dir, sec_flags, cipher_id, kdf_rounds = struct.unpack_from(
        "<iiIiii", raw, 4
    )
    cluster_size = raw_cs if raw_cs in _VALID_CLUSTER_SIZES else 512
    return _Header(
        cluster_size=cluster_size,
        root_dir_cluster=root_dir,
        security_flags=sec_flags,
        cipher_id=cipher_id,
        kdf_rounds=max(0, kdf_rounds),
        salt=raw[0x1C:0x3C],
        salt_check=raw[0x3C:0x5C],
        file_guid=_format_guid(raw[0x70:0x80]),
        type_guid=_format_guid(raw[0x80:0x90]),
        wrapped_key=raw[0x100:0x200],
    )


def _derive_content_key(header: _Header, password: str, device_guid: str | None = None) -> bytes:
    key_len = _CIPHER_KEY_LENS.get(header.cipher_id)
    if key_len is None:
        raise Banking4Error(f"Unsupported Banking4 cipher id ({header.cipher_id})")
    if header.kdf_rounds > MAX_KDF_ROUNDS:
        raise Banking4Error("Banking4 vault KDF rounds exceed safe limit")

    guid_bytes = b""
    if header.is_device_bound:
        if not (device_guid and device_guid.strip()):
            raise Banking4PasswordError("This vault is device-bound and requires a Device GUID")
        guid_bytes = _parse_guid_text(device_guid)

    pw_utf16 = password.encode("utf-16-le")
    digest = ripemd160(_PASS_CONSTANT + pw_utf16 + guid_bytes)

    pass_key = bytearray(32)
    running = 0
    for i in range(32):
        running ^= digest[i % 20]
        pass_key[i] = running

    salt = header.salt
    for _ in range(header.kdf_rounds):
        enc = Cipher(algorithms.AES(bytes(pass_key)), modes.ECB()).encryptor()  # noqa: S305
        x = enc.update(salt)
        for i in range(32):
            pass_key[i] ^= x[i]

    dec = Cipher(algorithms.AES(bytes(pass_key)), modes.ECB()).decryptor()  # noqa: S305
    decrypted_check = dec.update(header.salt_check)
    if not hmac.compare_digest(decrypted_check, salt):
        raise Banking4PasswordError("Wrong Banking4 vault password")

    dec_key = Cipher(algorithms.AES(bytes(pass_key)), modes.ECB()).decryptor()  # noqa: S305
    plain = dec_key.update(header.wrapped_key[:32])
    return plain[:key_len]


class _SubContainer:
    """In-memory read-only cluster/directory reader for a Banking4 .sub container."""

    def __init__(self, raw: bytes, password: str, device_guid: str | None = None) -> None:
        if len(raw) > MAX_VAULT_BYTES:
            raise Banking4Error("Banking4 vault file exceeds 64 MiB limit")
        self.header = _parse_header(raw)
        cs = self.header.cluster_size
        if len(raw) < 2 * cs or (len(raw) % cs) != 0:
            raise Banking4Error("Banking4 vault file size is not a valid multiple of cluster size")
        self._raw = raw
        self._cs = cs
        self._cluster_count = (len(raw) // cs) - 1
        self._entries_per_page = cs // 4
        self._table_pages = self._count_table_pages()
        self._content_key = _derive_content_key(self.header, password, device_guid=device_guid)

    def _cluster_bytes(self, n: int) -> bytes:
        if n < 0 or n >= self._cluster_count:
            raise Banking4Error("Corrupt Banking4 container (cluster index out of range)")
        start = (n + 1) * self._cs
        return self._raw[start : start + self._cs]

    def _count_table_pages(self) -> int:
        page_cluster = 0
        pages = 0
        while True:
            page = self._cluster_bytes(page_cluster)
            pages += 1
            status = page[0]
            if status == _STATUS_END:
                return pages
            if status == _STATUS_CHAINED:
                nxt = page[1] | (page[2] << 8) | (page[3] << 16)
                if nxt != page_cluster + self._entries_per_page:
                    raise Banking4Error("Corrupt Banking4 allocation table page link")
                page_cluster = nxt
            else:
                raise Banking4Error("Corrupt Banking4 allocation table status")

    def _is_table_cluster(self, n: int) -> bool:
        return (n % self._entries_per_page) == 0 and (
            n // self._entries_per_page
        ) < self._table_pages

    def _table_entry(self, n: int) -> bytes:
        page_idx = n // self._entries_per_page
        if page_idx >= self._table_pages:
            raise Banking4Error("Corrupt Banking4 allocation table (missing page)")
        page = self._cluster_bytes(page_idx * self._entries_per_page)
        off = (n % self._entries_per_page) * 4
        return page[off : off + 4]

    def _read_chain(self, first_cluster: int, max_bytes: int | None = None) -> bytes:
        if first_cluster == -1:
            return b""
        chunks: list[bytes] = []
        visited: set[int] = set()
        cur = first_cluster
        collected = 0
        while True:
            if cur <= 0 or cur >= self._cluster_count or self._is_table_cluster(cur):
                raise Banking4Error("Corrupt Banking4 cluster chain")
            if cur in visited:
                raise Banking4Error("Corrupt Banking4 container (cluster chain loop)")
            visited.add(cur)
            chunks.append(self._cluster_bytes(cur))
            collected += self._cs
            if max_bytes is not None and collected >= max_bytes:
                break
            entry = self._table_entry(cur)
            st = entry[0]
            if st == _STATUS_END:
                break
            if st == _STATUS_CHAINED:
                cur = entry[1] | (entry[2] << 8) | (entry[3] << 16)
                continue
            if st == _STATUS_FREE:
                raise Banking4Error("Corrupt Banking4 container (chain points to free cluster)")
            raise Banking4Error("Corrupt Banking4 allocation table entry")
        return b"".join(chunks)

    def _parse_dir_chain(self, first_cluster: int) -> list[_DirEntry]:
        data = self._read_chain(first_cluster)
        entries: list[_DirEntry] = []
        for off in range(0, len(data) - (len(data) % _DIR_ENTRY_SIZE), _DIR_ENTRY_SIZE):
            first_c, size, flags, name_len = struct.unpack_from("<iiBB", data, off)
            if first_c == 0 or size < 0 or name_len > _DIR_MAX_NAME_LEN:
                continue
            name_bytes = data[off + 10 : off + 10 + name_len]
            entries.append(
                _DirEntry(
                    name=name_bytes.decode("utf-8", errors="replace"),
                    name_bytes=name_bytes,
                    size=size,
                    flags=flags,
                    first_cluster=first_c,
                )
            )
        return entries

    def root_entries(self) -> list[_DirEntry]:
        return self._parse_dir_chain(self.header.root_dir_cluster)

    def read_dir(self, entry: _DirEntry) -> list[_DirEntry]:
        if not entry.is_dir:
            raise Banking4Error("Expected directory entry in Banking4 vault")
        return self._parse_dir_chain(entry.first_cluster)

    def read_file(self, entry: _DirEntry) -> bytes:
        if entry.is_dir:
            raise Banking4Error("Expected file entry in Banking4 vault")
        if entry.size == 0:
            return b""
        padded_len = ((entry.size + 15) // 16) * 16 if entry.is_encrypted else entry.size
        raw = self._read_chain(entry.first_cluster, max_bytes=padded_len)
        if len(raw) < padded_len:
            raise Banking4Error("Truncated file in Banking4 vault")
        if entry.is_encrypted:
            dec = Cipher(algorithms.AES(self._content_key), modes.ECB()).decryptor()  # noqa: S305
            plain = dec.update(raw[:padded_len])
            return plain[: entry.size]
        return raw[: entry.size]


# ---------------------------------------------------------------------------
# Record wire framing & primitive reader (docs/format/02-records-wire-format.md)
# ---------------------------------------------------------------------------


def _iter_records(data: bytes) -> list[bytes]:
    out: list[bytes] = []
    pos = 0
    n = len(data)
    while pos + 4 <= n:
        (size,) = struct.unpack_from("<i", data, pos)
        if size < 4 or size > _MAX_RECORD_SIZE or pos + 4 + size > n:
            break
        out.append(data[pos + 4 : pos + 4 + size])
        pos += 4 + size
    return out


class _WireReader:
    def __init__(self, body: bytes) -> None:
        self._body = body
        self._cursor = 0
        self._chunk_end = 0
        self.more_chunks = False
        self._open_chunk()

    def _open_chunk(self) -> None:
        if self._cursor + 4 > len(self._body):
            raise Banking4Error("Truncated Banking4 record chunk header")
        (hdr,) = struct.unpack_from("<I", self._body, self._cursor)
        size = hdr & _CHUNK_SIZE_MASK
        if size < 4 or self._cursor + size > len(self._body):
            raise Banking4Error("Invalid Banking4 record chunk size")
        self._chunk_end = self._cursor + size
        self.more_chunks = bool(hdr & _MORE_CHUNKS_FLAG)
        self._cursor += 4

    def next_chunk(self) -> bool:
        if not self.more_chunks:
            return False
        self._cursor = self._chunk_end
        self._open_chunk()
        return True

    def _remaining(self) -> int:
        return max(0, self._chunk_end - self._cursor)

    def _take(self, n: int) -> bytes | None:
        if n > self._remaining():
            return None
        end = self._cursor + n
        res = self._body[self._cursor : end]
        self._cursor = end
        return res

    def u8(self) -> int:
        b = self._take(1)
        return b[0] if b is not None else 0

    def bool(self) -> bool:
        return self.u8() != 0

    def u16(self) -> int:
        b = self._take(2)
        return struct.unpack("<H", b)[0] if b is not None else 0

    def u16_signed(self) -> int:
        b = self._take(2)
        return struct.unpack("<h", b)[0] if b is not None else 0

    def i32(self) -> int:
        b = self._take(4)
        return struct.unpack("<i", b)[0] if b is not None else 0

    def i64(self) -> int:
        b = self._take(8)
        return struct.unpack("<q", b)[0] if b is not None else 0

    def decimal(self) -> Decimal:
        b = self._take(16)
        if b is None:
            return Decimal("0")
        lo, mid, hi, flags = struct.unpack("<4I", b)
        scale = (flags >> 16) & 0xFF
        if (flags & ~_DECIMAL_FLAGS_MASK) != 0 or scale > 28:
            raise Banking4Error("Invalid decimal value in Banking4 record")
        mag = lo + (mid << 32) + (hi << 64)
        val = Decimal(mag).scaleb(-scale)
        if (flags & 0x8000_0000) and mag != 0:
            val = -val
        return val

    def _length_prefix(self) -> int | None:
        b = self._take(2)
        if b is None:
            return None
        short = int(struct.unpack("<H", b)[0])
        if short != _LONG_STR_MARKER:
            return short
        b4 = self._take(4)
        if b4 is None:
            return None
        return int(struct.unpack("<i", b4)[0])

    def string(self) -> str | None:
        length = self._length_prefix()
        if length is None or length == 0:
            return None
        if length < 0:
            raise Banking4Error("Negative string length in Banking4 record")
        if length > self._remaining():
            self._cursor = len(self._body)
            return None
        raw = self._take(length)
        return raw.decode("utf-8", errors="replace") if raw is not None else None

    def skip_string(self) -> None:
        self.string()

    def code(self, width: int) -> str | None:
        if width <= 0:
            return None
        raw = self._take(width)
        if raw is None:
            return None
        text = raw.decode("latin-1").rstrip("\x00").strip(_CODE_WS_CHARS)
        return text or None

    def guid(self) -> str:
        raw = self._take(16)
        return _format_guid(raw) if raw is not None else "00000000-0000-0000-0000-000000000000"

    def date_clamped(self) -> date | None:
        raw = self._take(4)
        if raw is None:
            return None
        yr, mo, dy = struct.unpack("<HBB", raw)
        if yr == 0 or mo == 0 or dy == 0:
            return None
        yr = min(yr, 9999)
        mo = min(mo, 12)
        dy = min(dy, calendar.monthrange(yr, mo)[1])
        d = date(yr, mo, dy)
        return None if d == date(1, 1, 1) else d

    def date_raw(self) -> date | None:
        raw = self._take(4)
        if raw is None:
            return None
        yr_s, mo, dy = struct.unpack("<hBB", raw)
        if yr_s <= 0 or mo == 0 or dy == 0:
            return None
        yr = min(yr_s, 9999)
        mo = min(mo, 12)
        dy = min(dy, calendar.monthrange(yr, mo)[1])
        d = date(yr, mo, dy)
        return None if d == date(1, 1, 1) else d

    def date_strict(self) -> date | None:
        yr = self.u16()
        mo = self.u8()
        dy = self.u8()
        if yr == 0 or mo == 0 or dy == 0:
            return None
        if yr > 9999 or mo > 12 or dy > calendar.monthrange(yr, mo)[1]:
            raise Banking4Error("Impossible date in Banking4 record")
        d = date(yr, mo, dy)
        return None if d == date(1, 1, 1) else d

    def ticks(self) -> int | None:
        raw = self._take(8)
        if raw is None:
            return None
        val = struct.unpack("<q", raw)[0]
        if val < 0:
            raise Banking4Error("Negative ticks timestamp in Banking4 record")
        return None if val == 0 else val

    def time_hms(self) -> tuple[int, int, int] | None:
        raw = self._take(3)
        if raw is None or raw[0] == 0xFF:
            return None
        h, m, s = raw[0], raw[1], raw[2]
        if h > 23 or m > 59 or s > 59:
            raise Banking4Error("Out-of-range time in Banking4 record")
        return (h, m, s)


# ---------------------------------------------------------------------------
# High-level decoded models (Accounts & Bookings)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Banking4Account:
    oid: int
    kind_code: int
    kind_name: str
    name: str
    iban: str | None
    bic: str | None
    bank_code: str | None
    account_number: str | None
    country_code: str | None
    currency: str
    statement_balance: Decimal
    statement_balance_date: date | None
    has_statements: bool
    is_hidden: bool
    description: str | None = None


@dataclass(slots=True)
class Banking4Booking:
    oid: int
    account_oid: int
    amount: Decimal  # signed: negative for debits, positive for credits
    currency: str
    booking_date: date | None
    value_date: date | None
    counterparty_name: str | None
    counterparty_account: str | None
    counterparty_bic: str | None
    purpose: str
    booking_text: str | None
    primanota: str | None
    bank_reference: str | None
    end_to_end_id: str | None
    category: str | None
    notes: str | None
    booking_status: int  # 0=booked, 1=pending, 2=information
    split_flags: int
    batch_oid: int
    ungrouped: bool = False
    extra_fields: dict[str, Any] = field(default_factory=dict)

    @property
    def effective_batch_oid(self) -> int:
        return 0 if self.ungrouped else self.batch_oid

    @property
    def is_master(self) -> bool:
        bo = self.effective_batch_oid
        return bo not in (0, -1) and bo == self.oid

    @property
    def is_counted(self) -> bool:
        return not self.is_master

    @property
    def is_booked(self) -> bool:
        return self.booking_status == _BOOKING_STATUS_BOOKED


@dataclass(slots=True)
class Banking4VaultData:
    file_guid: str
    accounts: list[Banking4Account] = field(default_factory=list)
    bookings_by_account: dict[int, list[Banking4Booking]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def _decode_account(body: bytes) -> Banking4Account | None:
    r = _WireReader(body)
    oid = r.i32()
    _update_stamp = r.i32()
    kind_code = r.i32() & 0xFF
    country_code = r.code(2)
    bank_code = r.string()
    account_number = r.string()
    currency = r.code(3)
    name = r.string()
    r.skip_string()  # contact_name (bank access metadata — skipped)
    iban = r.string()
    bic = r.string()
    _holder_name = r.string()
    description = r.string()
    _last_download_date = r.date_clamped()
    _unused_15 = r.bool()
    _statement_retention_days = r.i32()
    _record_version = r.u8()
    _sync_flags = r.i32()
    _last_sync_date = r.date_clamped()
    stmt_balance_date = r.date_clamped()
    stmt_balance = r.decimal()

    for _ in range(4):
        r.bool()
    r.i32()
    _online_bal_date = r.date_clamped()
    _online_bal = r.decimal()
    r.skip_string()  # order_contact_name
    acct_flags = r.i32()

    if kind_code == 0x00:
        return None  # legacy placeholder record

    if kind_code == _ACCOUNT_KIND_CASH and currency in _CRYPTO_CURRENCIES:
        kind_code = _ACCOUNT_KIND_CRYPTO

    has_stmts = bool(kind_code & _STATEMENT_KINDS_MASK)
    if not has_stmts:
        stmt_balance = Decimal("0")
        stmt_balance_date = None

    clean_iban = "".join(iban.split()).upper() if iban else None
    return Banking4Account(
        oid=oid,
        kind_code=kind_code,
        kind_name=_ACCOUNT_KIND_NAMES.get(kind_code, f"kind_{kind_code}"),
        name=(name or description or clean_iban or account_number or f"Account {oid}").strip(),
        iban=clean_iban,
        bic=bic.strip().upper() if bic else None,
        bank_code=bank_code.strip() if bank_code else None,
        account_number=account_number.strip() if account_number else None,
        country_code=country_code.upper() if country_code else None,
        currency=(currency or "EUR").upper(),
        statement_balance=stmt_balance,
        statement_balance_date=stmt_balance_date,
        has_statements=has_stmts,
        is_hidden=bool(acct_flags & 0x01),
        description=description.strip() if description and description.strip() else None,
    )


def _split_lines(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [line for line in raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")]


def _decode_booking(body: bytes, *, account: Banking4Account) -> Banking4Booking:
    r = _WireReader(body)
    oid = r.i32()
    _update_stamp = r.i32()
    class_and_dir = r.u8()
    debit_flag = bool(class_and_dir & 1)
    amount_abs = r.decimal()
    stored_currency = r.code(3)
    counterparty_name = r.string()
    counterparty_account = r.string()
    counterparty_bank_code = r.string()
    counterparty_country = r.code(2)
    purpose_text = r.string()
    _scheduled_date = r.date_raw()
    order_id = r.string()
    category = r.string()

    legacy = not r.more_chunks
    end_to_end_id: str | None = None
    extra: dict[str, Any] = {}
    if counterparty_country:
        extra["counterparty_country"] = counterparty_country
    if order_id and order_id.strip():
        extra["order_id"] = order_id.strip()

    if not legacy:
        for key in (
            "counterparty_street",
            "counterparty_town",
        ):
            if (val := r.string()) and val.strip():
                extra[key] = val.strip()
        end_to_end_id = r.string()
        for key in (
            "payment_info_id",
            "purpose_code",
            "category_purpose_code",
            "mandate_id",
        ):
            if (val := r.string()) and val.strip():
                extra[key] = val.strip()
        if m_date := r.date_raw():
            extra["mandate_signed_date"] = m_date.isoformat()
        for key in (
            "creditor_id",
            "local_instrument_code",
            "sequence_type",
            "ultimate_counterparty_name",
        ):
            if (val := r.string()) and val.strip():
                extra[key] = val.strip()
        cost_bearer = r.u8()
        if cost_bearer:
            extra["cost_bearer"] = cost_bearer
        r.i32()  # cost_bearer_account_oid
        for key in (
            "intl_remittance_method",
            "intl_remittance_instruction",
            "counterparty_bank_name",
            "counterparty_bank_street",
            "counterparty_bank_town",
        ):
            if (val := r.string()) and val.strip():
                extra[key] = val.strip()
        r.i32()  # stored_scheme_type
        r.time_hms()  # scheduled_time
        if (reg_code := r.string()) and reg_code.strip():
            extra["regulatory_reporting_code"] = reg_code.strip()

    r.next_chunk()

    booking_date = r.date_raw()
    value_date = r.date_raw()
    tx_code = r.i32()
    booking_text = r.string()
    primanota = r.string()
    _entry_bits = r.u8()
    _color_flag = r.i32()
    split_flags = r.u8()
    stored_batch_oid = r.i32()
    bank_reference = r.string()
    notes = r.string()
    stored_status = r.u8()
    gvc = r.u16_signed()
    gvc_extension = r.u16_signed()
    analysis_date = r.date_clamped()
    transaction_date = r.date_clamped()
    swift_tx_code = r.string()
    vat_amount = r.decimal()
    vat_rate_type = r.u8()
    instructed_amount = r.decimal()
    instructed_currency = r.code(3)
    charges_amount = r.decimal()
    charges_currency = r.code(3)
    debit_return_order_id = r.string()
    debit_return_date = r.date_raw()
    r.time_hms()  # debit_return_time
    virtual_iban = r.string()

    if account.kind_code == _ACCOUNT_KIND_CASH:
        value_date = None
        analysis_date = None
        transaction_date = None

    if tx_code:
        extra["transaction_code"] = tx_code
    if gvc:
        extra["gvc"] = gvc
    if gvc_extension:
        extra["gvc_extension"] = gvc_extension
    if analysis_date is not None:
        extra["analysis_date"] = analysis_date.isoformat()
    if transaction_date is not None:
        extra["transaction_date"] = transaction_date.isoformat()
    if swift_tx_code and swift_tx_code.strip():
        extra["swift_transaction_code"] = swift_tx_code.strip()
    if vat_amount != 0:
        extra["vat_amount"] = str(vat_amount)
    if vat_rate_type:
        extra["vat_rate_type"] = vat_rate_type
    if instructed_amount != 0:
        extra["instructed_amount"] = str(instructed_amount)
    if instructed_currency:
        extra["instructed_currency"] = instructed_currency
    if charges_amount != 0:
        extra["charges_amount"] = str(charges_amount)
    if charges_currency:
        extra["charges_currency"] = charges_currency
    if debit_return_order_id and debit_return_order_id.strip():
        extra["debit_return_order_id"] = debit_return_order_id.strip()
    if debit_return_date is not None:
        extra["debit_return_date"] = debit_return_date.isoformat()
    if virtual_iban and virtual_iban.strip():
        extra["virtual_iban"] = "".join(virtual_iban.split()).upper()

    booking_status = (
        _BOOKING_STATUS_PENDING
        if (booking_date is None and stored_status == _BOOKING_STATUS_BOOKED)
        else stored_status
    )

    is_any_master = bool(split_flags & (_SPLIT_MASTER | _BATCH_MASTER))
    if stored_batch_oid in (0, -1) and is_any_master:
        batch_oid = oid
    elif stored_batch_oid == -1:
        batch_oid = 0
    else:
        batch_oid = stored_batch_oid

    signed_amt = -amount_abs if (debit_flag and amount_abs != 0) else amount_abs
    currency = (
        (stored_currency or account.currency)
        if account.kind_code == _ACCOUNT_KIND_PAYPAL
        else account.currency
    )
    purpose_lines = [ln.strip() for ln in _split_lines(purpose_text) if ln.strip()]
    purpose = " ".join(purpose_lines)
    clean_cat = category.strip() if category and category.strip() else None

    return Banking4Booking(
        oid=oid,
        account_oid=account.oid,
        amount=signed_amt,
        currency=currency.upper(),
        booking_date=booking_date,
        value_date=value_date,
        counterparty_name=counterparty_name.strip() if counterparty_name else None,
        counterparty_account=(
            "".join(counterparty_account.split()).upper() if counterparty_account else None
        ),
        counterparty_bic=counterparty_bank_code.strip().upper() if counterparty_bank_code else None,
        purpose=purpose,
        booking_text=booking_text.strip() if booking_text else None,
        primanota=primanota.strip() if primanota else None,
        bank_reference=bank_reference.strip() if bank_reference else None,
        end_to_end_id=end_to_end_id.strip() if end_to_end_id else None,
        category=clean_cat,
        notes=notes.strip() if notes else None,
        booking_status=booking_status,
        split_flags=split_flags,
        batch_oid=batch_oid,
        extra_fields=extra,
    )


def _regroup_bookings(bookings: list[Banking4Booking]) -> None:
    """Replicate Banking4's split/batch regrouping so orphaned masters/slaves are ungrouped."""
    if not bookings:
        return
    today = date.today()

    def _sort_key(idx: int) -> tuple[int, int, int, int]:
        b = bookings[idx]
        d = b.booking_date or today
        role = 0 if b.batch_oid in (0, -1) else (1 if b.batch_oid == b.oid else 2)
        group = b.oid if role == 0 else b.batch_oid
        is_not_master = 0 if role == 1 else 1
        return (d.toordinal(), group, is_not_master, b.oid)

    order = sorted(range(len(bookings)), key=_sort_key)
    cur_master_idx: int | None = None
    cur_master_oid: int = 0
    cur_slaves = 0

    for idx in order:
        b = bookings[idx]
        role = 0 if b.batch_oid in (0, -1) else (1 if b.batch_oid == b.oid else 2)
        if role == 1:
            if cur_master_idx is not None and cur_slaves == 0:
                bookings[cur_master_idx].ungrouped = True
            cur_master_idx = idx
            cur_master_oid = b.oid
            cur_slaves = 0
        elif role == 2:
            if cur_master_idx is not None and b.batch_oid == cur_master_oid:
                cur_slaves += 1
            else:
                b.ungrouped = True
        else:
            if cur_master_idx is not None and cur_slaves == 0:
                bookings[cur_master_idx].ungrouped = True
            cur_master_idx = None
            cur_master_oid = 0
            cur_slaves = 0

    if cur_master_idx is not None and cur_slaves == 0:
        bookings[cur_master_idx].ungrouped = True


def read_banking4_vault(
    raw_bytes: bytes,
    *,
    password: str,
    device_guid: str | None = None,
) -> Banking4VaultData:
    """Decrypt and parse accounts + bookings from a Banking4 (.sub) vault in memory.

    Strictly allowlist-based: ONLY reads ``AcctsNew`` (or legacy ``Accts``) and
    ``Acct<oid>/Stmt`` (or legacy ``StmtMasterEntries``). Bank access credentials,
    contacts, outbox, and online traces are NEVER read or decrypted.
    """
    container = _SubContainer(raw_bytes, password, device_guid=device_guid)
    root = container.root_entries()
    by_name: dict[bytes, _DirEntry] = {}
    for ent in root:
        by_name.setdefault(ent.name_bytes, ent)

    accts_entry = by_name.get(b"AcctsNew") or by_name.get(b"Accts")
    if accts_entry is None or accts_entry.is_dir:
        raise Banking4Error("Banking4 vault contains no AcctsNew/Accts collection")

    vault_data = Banking4VaultData(file_guid=container.header.file_guid)
    accts_bytes = container.read_file(accts_entry)
    for rec in _iter_records(accts_bytes):
        try:
            acct = _decode_account(rec)
        except Banking4Error as exc:
            vault_data.warnings.append(f"Skipped unreadable account record: {exc}")
            continue
        if acct is not None:
            vault_data.accounts.append(acct)

    for acct in vault_data.accounts:
        if not acct.has_statements:
            continue
        dir_key = f"Acct{acct.oid}".encode("ascii")
        acct_dir = by_name.get(dir_key)
        if acct_dir is None or not acct_dir.is_dir:
            vault_data.bookings_by_account[acct.oid] = []
            continue
        sub_entries = {e.name_bytes: e for e in container.read_dir(acct_dir)}
        stmt_entry = sub_entries.get(b"Stmt") or sub_entries.get(b"StmtMasterEntries")
        if stmt_entry is None or stmt_entry.is_dir:
            vault_data.bookings_by_account[acct.oid] = []
            continue
        stmt_bytes = container.read_file(stmt_entry)
        bookings: list[Banking4Booking] = []
        for rec in _iter_records(stmt_bytes):
            try:
                bookings.append(_decode_booking(rec, account=acct))
            except Banking4Error as exc:
                vault_data.warnings.append(f"Skipped unreadable booking in {acct.name}: {exc}")
        _regroup_bookings(bookings)
        vault_data.bookings_by_account[acct.oid] = bookings

    return vault_data
