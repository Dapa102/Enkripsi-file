"""Mesin enkripsi/dekripsi berkas: AES-256-GCM dibungkus RSA-OAEP.

Format berkas ``.enc`` (versi 1)::

    MAGIC "ENCFILE1"          8 byte
    VERSI, FLAG, BIT, NM      1+1+2+2 byte
    NAMA ASLI                 NM byte (UTF-8)
    UKURAN ASLI               8 byte (uint64, little-endian)
    SHA-256 ASLI              32 byte
    NONCE                     12 byte
    DURASI ENKRIPSI           8 byte (float64, detik)
    UKURAN CHUNK              4 byte (uint32)
    PANJANG KUNCI TERBUNGKUS  2 byte (uint16)
    KUNCI AES TERBUNGKUS      panjang kunci RSA (bit/8)
    CIPHERTEXT                sepanjang berkas asli
    TAG GCM                   16 byte

Kunci AES-256 dan nonce dibuat acak untuk setiap berkas, lalu kunci AES
dibungkus dengan kunci publik RSA pemilik. Dengan demikian berkas besar
tetap cepat (AES) tanpa kehilangan keamanan kunci asimetris (RSA).
"""

from __future__ import annotations

import hashlib
import os
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import metadata
from errors import (
    FormatTidakValid,
    IntegritasGagal,
    KunciTidakValid,
    UkuranTerlaluBesar,
)

MAGIC = b"ENCFILE1"
VERSI = 1
NONCE_BYTE = 12
TAG_BYTE = 16
CHUNK_DEFAULT = 1024 * 1024
BATAS_UKURAN_BYTES = 20 * 1024 * 1024  # 20 MiB, batas berkas yang dienkripsi
ALGORITMA_KUNCI = "RSA-{bit}-OAEP-SHA256"
ALGORITMA_ISI = "AES-256-GCM"

Progres = Optional[Callable[[float], None]]


@dataclass
class HasilOperasi:
    """Ringkasan hasil enkripsi/dekripsi untuk ditampilkan dan dicatat."""

    aksi: str
    berkas_masuk: str
    berkas_keluar: str
    ukuran_bytes: int
    durasi_detik: float
    throughput_mbps: float
    sha256: str
    path_meta: Optional[str] = None
    path_log: Optional[str] = None
    bit_kunci: int = 0
    durasi_enkripsi_detik: Optional[float] = None


# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------


def _aad(bit: int, nama: str, ukuran: int, chunk: int) -> bytes:
    """Data tambahan yang diautentikasi GCM (nama, ukuran, algoritma, chunk)."""
    nama_bytes = Path(nama).name.encode("utf-8")[:65535]
    return b"".join(
        [
            MAGIC,
            struct.pack("<BBHH", VERSI, 0, bit, len(nama_bytes)),
            nama_bytes,
            struct.pack("<Q", ukuran),
            struct.pack("<I", chunk),
        ]
    )


def _tulis_header(fout, *, nama, ukuran, nonce, wrapped, bit, chunk):
    data_nama = Path(nama).name.encode("utf-8")[:65535]
    fout.write(MAGIC)
    fout.write(struct.pack("<BBHH", VERSI, 0, bit, len(data_nama)))
    fout.write(data_nama)
    fout.write(struct.pack("<Q", ukuran))

    pos_hash = fout.tell()
    fout.write(b"\x00" * 32)  # placeholder SHA-256, diisi setelah selesai

    fout.write(nonce)
    pos_durasi = fout.tell()
    fout.write(struct.pack("<d", 0.0))  # placeholder durasi

    fout.write(struct.pack("<I", chunk))
    fout.write(struct.pack("<H", len(wrapped)))
    fout.write(wrapped)
    return pos_hash, pos_durasi


def _baca_header(fin) -> tuple[dict, int]:
    def baca(n: int, pesan: str) -> bytes:
        data = fin.read(n)
        if len(data) != n:
            raise FormatTidakValid(pesan)
        return data

    if baca(8, "Berkas bukan berkas .enc yang valid.") != MAGIC:
        raise FormatTidakValid("Berkas bukan berkas .enc yang valid.")

    versi, _flag, bit, panjang_nama = struct.unpack(
        "<BBHH", baca(6, "Header berkas .enc rusak.")
    )
    if versi != VERSI:
        raise FormatTidakValid(f"Versi berkas .enc ({versi}) tidak didukung.")

    nama = baca(panjang_nama, "Nama berkas pada header rusak.").decode(
        "utf-8", "replace"
    )
    ukuran = struct.unpack("<Q", baca(8, "Header berkas .enc rusak."))[0]
    sha256 = baca(32, "Header berkas .enc rusak.").hex()
    nonce = baca(NONCE_BYTE, "Header berkas .enc rusak.")
    durasi = struct.unpack("<d", baca(8, "Header berkas .enc rusak."))[0]
    chunk = struct.unpack("<I", baca(4, "Header berkas .enc rusak."))[0]
    panjang_wrapped = struct.unpack("<H", baca(2, "Header berkas .enc rusak."))[0]

    if panjang_wrapped != bit // 8:
        raise FormatTidakValid("Panjang kunci terbungkus tidak sesuai header.")
    wrapped = baca(panjang_wrapped, "Kunci terbungkus pada header rusak.")

    header = {
        "versi": versi,
        "bit": bit,
        "nama": nama,
        "ukuran": ukuran,
        "sha256": sha256,
        "nonce": nonce,
        "durasi_enkripsi": durasi,
        "chunk": chunk,
        "wrapped": wrapped,
        "panjang_header": fin.tell(),
    }
    return header, header["panjang_header"]


def baca_info_berkas(path) -> dict:
    """Baca header .enc tanpa membutuhkan kunci (nama, ukuran, algoritma)."""
    with open(path, "rb") as fin:
        header, _ = _baca_header(fin)
    return header


# ---------------------------------------------------------------------------
# Util
# ---------------------------------------------------------------------------


def _laporkan(progres: Progres, fraksi: float) -> None:
    if progres is None:
        return
    try:
        progres(0.0 if fraksi < 0 else 1.0 if fraksi > 1 else fraksi)
    except Exception:
        # Progres hanya informasi; kegagalan callback tidak boleh membatalkan
        # operasi kriptografi.
        pass


def _throughput_mbps(ukuran: int, durasi: float) -> float:
    if durasi <= 0:
        return 0.0
    return (ukuran / (1024 * 1024)) / durasi


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _meta_dasar(header: dict) -> dict:
    return {
        "versi": 1,
        "berkas": {
            "nama_asli": header["nama"],
            "ukuran_asli_bytes": header["ukuran"],
            "sha256_asli": header["sha256"],
            "algoritma": {
                "kunci": ALGORITMA_KUNCI.format(bit=header["bit"]),
                "isi": ALGORITMA_ISI,
                "ukuran_chunk_bytes": header["chunk"],
            },
        },
    }


# ---------------------------------------------------------------------------
# Enkripsi
# ---------------------------------------------------------------------------


def enkripsi_berkas(
    berkas_masuk,
    berkas_keluar,
    kunci_publik,
    *,
    chunk_size: int = CHUNK_DEFAULT,
    nama_asli: Optional[str] = None,
    path_meta=None,
    path_log=None,
    progres: Progres = None,
) -> HasilOperasi:
    """Enkripsi ``berkas_masuk`` menjadi ``berkas_keluar`` (.enc).

    ``kunci_publik`` adalah kunci publik RSA pemilik (objek ``RSAPublicKey``).
    Demi kompatibilitas, objek kunci privat juga diterima dan kunci publiknya
    diturunkan otomatis. ``nama_asli`` dipakai untuk nama di header ketika
    berkas sumber merupakan salinan sementara (mis. hasil ekstrak ZIP).
    ``path_meta`` dan ``path_log`` bersifat opsional; bila diisi, metadata JSON
    dan baris log ditulis setelah enkripsi berhasil.
    """
    masuk = Path(berkas_masuk)
    keluar = Path(berkas_keluar)

    if not masuk.is_file():
        raise FileNotFoundError(f"Berkas sumber tidak ditemukan: {masuk}")

    # Normalisasi: enkripsi selalu memakai bagian publik dari kunci.
    if not hasattr(kunci_publik, "encrypt"):
        kunci_publik = kunci_publik.public_key()

    nama_header = (
        Path(str(nama_asli).replace("\\", "/")).name
        if nama_asli
        else masuk.name
    )
    ukuran = masuk.stat().st_size
    if ukuran > BATAS_UKURAN_BYTES:
        raise UkuranTerlaluBesar(
            f"Ukuran berkas {metadata.format_ukuran_detail(ukuran)} melebihi "
            f"batas {metadata.format_ukuran_detail(BATAS_UKURAN_BYTES)}."
        )

    if keluar.exists():
        raise FileExistsError(f"Berkas tujuan sudah ada: {keluar}")
    if masuk.resolve() == keluar.resolve():
        raise ValueError("Berkas sumber dan tujuan tidak boleh sama.")
    if chunk_size <= 0:
        raise ValueError("Ukuran chunk harus lebih dari 0 byte.")

    keluar.parent.mkdir(parents=True, exist_ok=True)
    bit = kunci_publik.key_size
    aes_key = os.urandom(32)
    nonce = os.urandom(NONCE_BYTE)
    wrapped = kunci_publik.encrypt(aes_key, _oaep())
    enkriptor = Cipher(algorithms.AES(aes_key), modes.GCM(nonce)).encryptor()
    enkriptor.authenticate_additional_data(
        _aad(bit, nama_header, ukuran, chunk_size)
    )

    mulai = time.perf_counter()
    hasher = hashlib.sha256()
    terpakai = 0

    try:
        with open(masuk, "rb") as fin, open(keluar, "wb") as fout:
            pos_hash, pos_durasi = _tulis_header(
                fout,
                nama=nama_header,
                ukuran=ukuran,
                nonce=nonce,
                wrapped=wrapped,
                bit=bit,
                chunk=chunk_size,
            )

            while True:
                blok = fin.read(chunk_size)
                if not blok:
                    break
                hasher.update(blok)
                fout.write(enkriptor.update(blok))
                terpakai += len(blok)
                _laporkan(progres, terpakai / ukuran if ukuran else 1.0)

            fout.write(enkriptor.finalize())
            fout.write(enkriptor.tag)

            durasi = time.perf_counter() - mulai
            _laporkan(progres, 1.0)

            posisi_akhir = fout.tell()
            fout.seek(pos_hash)
            fout.write(hasher.digest())
            fout.seek(pos_durasi)
            fout.write(struct.pack("<d", durasi))
            fout.seek(posisi_akhir)
            fout.flush()
            os.fsync(fout.fileno())
    except BaseException:
        try:
            keluar.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    sha_hex = hasher.hexdigest()
    hasil = HasilOperasi(
        aksi="ENKRIPSI",
        berkas_masuk=str(masuk),
        berkas_keluar=str(keluar),
        ukuran_bytes=ukuran,
        durasi_detik=durasi,
        throughput_mbps=_throughput_mbps(ukuran, durasi),
        sha256=sha_hex,
        bit_kunci=bit,
    )

    header = {
        "bit": bit,
        "nama": nama_header,
        "ukuran": ukuran,
        "sha256": sha_hex,
        "chunk": chunk_size,
    }
    if path_meta:
        meta = _meta_dasar(header)
        meta["berkas"]["berkas_terenkripsi"] = keluar.name
        meta["berkas"]["ukuran_terenkripsi_bytes"] = keluar.stat().st_size
        meta["enkripsi"] = {
            "pada": metadata.waktu_sekarang(),
            "durasi_detik": round(durasi, 6),
            "throughput_mbps": round(hasil.throughput_mbps, 3),
        }
        metadata.simpan_json(path_meta, meta)
        hasil.path_meta = str(path_meta)

    if path_log:
        metadata.catat_log(
            path_log,
            "ENKRIPSI",
            f"{nama_header} -> {keluar.name}",
            ukuran,
            durasi,
            hasil.throughput_mbps,
        )
        hasil.path_log = str(path_log)

    return hasil


# ---------------------------------------------------------------------------
# Dekripsi
# ---------------------------------------------------------------------------


def _dekripsi_inti(
    berkas_enc,
    tujuan,
    kunci_privat,
    progres: Progres = None,
) -> tuple[dict, float, str, int]:
    """Dekripsi ke file object ``tujuan`` (atau None untuk verifikasi saja)."""
    with open(berkas_enc, "rb") as fin:
        header, panjang_header = _baca_header(fin)
        ukuran_berkas = os.path.getsize(berkas_enc)
        panjang_cipher = ukuran_berkas - panjang_header - TAG_BYTE

        if panjang_cipher < 0:
            raise FormatTidakValid("Struktur berkas .enc tidak lengkap.")
        if panjang_cipher != header["ukuran"]:
            raise FormatTidakValid(
                "Ukuran isi pada header tidak sesuai dengan ukuran berkas."
            )
        if header["bit"] != kunci_privat.key_size:
            raise KunciTidakValid(
                f"Berkas dienkripsi dengan kunci RSA-{header['bit']}, "
                f"sedangkan kunci yang diberikan RSA-{kunci_privat.key_size}."
            )

        try:
            aes_key = kunci_privat.decrypt(header["wrapped"], _oaep())
        except ValueError:
            raise KunciTidakValid(
                "Kunci privat tidak cocok dengan berkas .enc ini."
            )
        if len(aes_key) != 32:
            raise FormatTidakValid("Panjang kunci AES pada berkas tidak valid.")

        dekriptor = Cipher(algorithms.AES(aes_key), modes.GCM(header["nonce"])).decryptor()
        dekriptor.authenticate_additional_data(
            _aad(header["bit"], header["nama"], header["ukuran"], header["chunk"])
        )
        chunk = header["chunk"] or CHUNK_DEFAULT
        hasher = hashlib.sha256()
        mulai = time.perf_counter()
        sisa = panjang_cipher
        total = 0

        while sisa > 0:
            blok = fin.read(min(chunk, sisa))
            if not blok:
                raise FormatTidakValid("Berkas .enc terpotong.")
            polos = dekriptor.update(blok)
            hasher.update(polos)
            if tujuan is not None:
                tujuan.write(polos)
            total += len(polos)
            sisa -= len(blok)
            _laporkan(
                progres,
                (panjang_cipher - sisa) / panjang_cipher if panjang_cipher else 1.0,
            )

        tag = fin.read(TAG_BYTE)
        if len(tag) != TAG_BYTE:
            raise FormatTidakValid("Tag autentikasi pada berkas .enc tidak ditemukan.")

        try:
            sisa_polos = dekriptor.finalize_with_tag(tag)
        except InvalidTag:
            raise IntegritasGagal(
                "Verifikasi gagal: berkas telah diubah/rusak, "
                "atau passphrase/kunci tidak cocok."
            )

        if sisa_polos:
            hasher.update(sisa_polos)
            if tujuan is not None:
                tujuan.write(sisa_polos)
            total += len(sisa_polos)

        durasi = time.perf_counter() - mulai
        sha_hex = hasher.hexdigest()
        _laporkan(progres, 1.0)

        if total != header["ukuran"] or sha_hex != header["sha256"]:
            raise IntegritasGagal(
                "Verifikasi gagal: isi berkas tidak cocok dengan metadata header."
            )

        return header, durasi, sha_hex, total


def dekripsi_berkas(
    berkas_enc,
    berkas_keluar,
    kunci_privat,
    *,
    path_meta=None,
    path_log=None,
    progres: Progres = None,
) -> HasilOperasi:
    """Dekripsi ``berkas_enc`` menjadi ``berkas_keluar``.

    Bila ``path_meta`` diisi, metadata yang sama diperbarui dengan bagian
    ``dekripsi`` (durasi, waktu, throughput).
    """
    masuk = Path(berkas_enc)
    keluar = Path(berkas_keluar)

    if not masuk.is_file():
        raise FileNotFoundError(f"Berkas .enc tidak ditemukan: {masuk}")
    if keluar.exists():
        raise FileExistsError(f"Berkas tujuan sudah ada: {keluar}")
    if masuk.resolve() == keluar.resolve():
        raise ValueError("Berkas sumber dan tujuan tidak boleh sama.")

    keluar.parent.mkdir(parents=True, exist_ok=True)

    try:
        with open(keluar, "wb") as fout:
            header, durasi, sha_hex, total = _dekripsi_inti(
                masuk, fout, kunci_privat, progres
            )
            fout.flush()
            os.fsync(fout.fileno())
    except BaseException:
        try:
            keluar.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    hasil = HasilOperasi(
        aksi="DEKRIPSI",
        berkas_masuk=str(masuk),
        berkas_keluar=str(keluar),
        ukuran_bytes=total,
        durasi_detik=durasi,
        throughput_mbps=_throughput_mbps(total, durasi),
        sha256=sha_hex,
        bit_kunci=header["bit"],
        durasi_enkripsi_detik=header["durasi_enkripsi"],
    )

    if path_meta:
        meta = metadata.baca_json(path_meta)
        if not meta:
            meta = _meta_dasar(header)
        meta.setdefault("berkas", _meta_dasar(header)["berkas"])
        meta["berkas"]["berkas_terenkripsi"] = masuk.name
        meta["berkas"]["ukuran_terenkripsi_bytes"] = masuk.stat().st_size
        if "enkripsi" not in meta and header["durasi_enkripsi"] > 0:
            meta["enkripsi"] = {
                "durasi_detik": round(header["durasi_enkripsi"], 6),
                "sumber": "header .enc",
            }
        meta["dekripsi"] = {
            "pada": metadata.waktu_sekarang(),
            "durasi_detik": round(durasi, 6),
            "throughput_mbps": round(hasil.throughput_mbps, 3),
        }
        metadata.simpan_json(path_meta, meta)
        hasil.path_meta = str(path_meta)

    if path_log:
        metadata.catat_log(
            path_log,
            "DEKRIPSI",
            f"{masuk.name} -> {keluar.name}",
            total,
            durasi,
            hasil.throughput_mbps,
        )
        hasil.path_log = str(path_log)

    return hasil


# ---------------------------------------------------------------------------
# Verifikasi & hapus berkas asli (fitur opsional)
# ---------------------------------------------------------------------------


def verifikasi_berkas_terenkripsi(
    berkas_enc, kunci_privat, progres: Progres = None
) -> dict:
    """Dekripsi tanpa menyimpan hasil untuk memastikan berkas dapat dibuka.

    Melempar ``IntegritasGagal``/``KunciTidakValid`` bila verifikasi gagal.
    """
    header, _durasi, _sha, _total = _dekripsi_inti(
        berkas_enc, None, kunci_privat, progres
    )
    return header


def hapus_asli_setelah_verifikasi(
    berkas_asli, berkas_enc, kunci_privat, progres: Progres = None
) -> None:
    """Verifikasi .enc lalu hapus berkas asli.

    Penghapusan hanya dilakukan bila dekripsi uji berhasil dan SHA-256
    isi berkas cocok dengan header. Jika verifikasi gagal, tidak ada yang
    dihapus dan exception diteruskan ke pemanggil.
    """
    verifikasi_berkas_terenkripsi(berkas_enc, kunci_privat, progres)
    os.remove(berkas_asli)
