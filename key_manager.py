"""Pembuatan dan pemuatan pasangan kunci RSA (publik + privat).

Kunci privat disimpan sebagai PEM PKCS#8 terenkripsi passphrase dan hanya
dipakai untuk **dekripsi**. Kunci publik disimpan sebagai PEM biasa dan
dipakai untuk **enkripsi**. Memisahkan keduanya berarti halaman enkripsi
tidak pernah membutuhkan kunci rahasia.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from errors import KunciTidakValid, PassphraseSalah

PANJANG_MIN_PASSPHRASE = 8
BIT_DEFAULT = 3072
BIT_DIDUKUNG = (2048, 3072, 4096)


def _validasi_passphrase(passphrase: str) -> None:
    if not passphrase:
        raise KunciTidakValid("Passphrase tidak boleh kosong.")
    if len(passphrase) < PANJANG_MIN_PASSPHRASE:
        raise KunciTidakValid(
            f"Passphrase minimal {PANJANG_MIN_PASSPHRASE} karakter."
        )


def path_publik(path_privat) -> Path:
    """Nama file publik yang berpasangan dengan ``path_privat``.

    ``kunci.pem`` menjadi ``kunci.pub.pem``; nama tanpa akhiran ``.pem``
    mendapat tambahan ``.pub.pem``.
    """
    path = Path(path_privat)
    if path.name.lower().endswith(".pem"):
        return path.with_name(path.name[:-4] + ".pub.pem")
    return Path(str(path) + ".pub.pem")


def _kunci_publik(kunci):
    """Ambil objek kunci publik dari kunci publik maupun privat."""
    if isinstance(kunci, rsa.RSAPublicKey):
        return kunci
    return kunci.public_key()


def _tulis_atomik(path: Path, data: bytes, mode: int) -> None:
    """Tulis ``data`` ke ``path`` lewat file sementara dan ``os.replace``."""
    fd, sementara = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name, suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "wb") as berkas:
            berkas.write(data)
            berkas.flush()
            os.fsync(berkas.fileno())
        os.chmod(sementara, mode)
        os.replace(sementara, path)
    finally:
        if os.path.exists(sementara):
            try:
                os.remove(sementara)
            except OSError:
                pass


def buat_kunci(
    path,
    passphrase: str,
    bit: int = BIT_DEFAULT,
    timpa: bool = False,
    path_pub=None,
):
    """Buat pasangan kunci RSA dan simpan kunci publik + privat.

    Kunci privat ditulis ke ``path`` (PEM PKCS#8 terenkripsi, izin ``0600``)
    dan kunci publik ke ``path_pub`` (default: :func:`path_publik` dari
    ``path``, izin ``0644``). Mengembalikan objek kunci privat.
    """
    _validasi_passphrase(passphrase)
    if bit not in BIT_DIDUKUNG:
        raise KunciTidakValid(
            "Ukuran kunci harus salah satu dari: "
            + ", ".join(str(b) for b in BIT_DIDUKUNG)
        )

    path = Path(path)
    tujuan_pub = Path(path_pub) if path_pub else path_publik(path)
    if tujuan_pub == path:
        raise KunciTidakValid(
            "Lokasi kunci publik tidak boleh sama dengan kunci privat."
        )

    if path.exists() and not timpa:
        raise FileExistsError(f"File kunci privat sudah ada: {path}")
    if tujuan_pub.exists() and not timpa:
        raise FileExistsError(f"File kunci publik sudah ada: {tujuan_pub}")

    path.parent.mkdir(parents=True, exist_ok=True)
    tujuan_pub.parent.mkdir(parents=True, exist_ok=True)

    privat_sudah_ada = path.exists()
    kunci = rsa.generate_private_key(public_exponent=65537, key_size=bit)
    pem_privat = kunci.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            passphrase.encode("utf-8")
        ),
    )
    pem_publik = _kunci_publik(kunci).public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    _tulis_atomik(path, pem_privat, 0o600)
    try:
        _tulis_atomik(tujuan_pub, pem_publik, 0o644)
    except BaseException:
        # Jangan tinggalkan kunci privat baru tanpa pasangan publik.
        if not privat_sudah_ada:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    return kunci


def muat_kunci(path, passphrase: str):
    """Muat kunci privat RSA dari file PEM berpassphrase."""
    path = Path(path)
    if not path.is_file():
        raise KunciTidakValid(f"File kunci tidak ditemukan: {path}")

    try:
        kunci = serialization.load_pem_private_key(
            path.read_bytes(), password=passphrase.encode("utf-8")
        )
    except TypeError:
        if not passphrase:
            raise PassphraseSalah("Passphrase tidak boleh kosong.")
        raise KunciTidakValid(
            "File PEM bukan kunci privat terenkripsi. "
            "Sistem ini membutuhkan kunci privat yang dilindungi passphrase."
        )
    except ValueError:
        raise PassphraseSalah("Passphrase salah atau file kunci rusak.")

    if not isinstance(kunci, rsa.RSAPrivateKey):
        raise KunciTidakValid("File PEM bukan kunci privat RSA.")
    return kunci


def muat_kunci_publik(path):
    """Muat kunci publik RSA dari file PEM (tidak membutuhkan passphrase)."""
    path = Path(path)
    if not path.is_file():
        raise KunciTidakValid(f"File kunci publik tidak ditemukan: {path}")

    data = path.read_bytes()
    try:
        kunci = serialization.load_pem_public_key(data)
    except (ValueError, TypeError):
        if b"PRIVATE KEY" in data:
            raise KunciTidakValid(
                "File yang diunggah adalah kunci privat. "
                "Gunakan kunci publik (namafile.pub.pem) untuk enkripsi."
            )
        raise KunciTidakValid("File PEM bukan kunci publik RSA yang valid.")

    if not isinstance(kunci, rsa.RSAPublicKey):
        raise KunciTidakValid("File PEM bukan kunci publik RSA.")
    return kunci


def ekspor_kunci_publik(
    path_privat, passphrase: str, path_keluar=None, timpa: bool = False
) -> Path:
    """Turunkan kunci publik dari kunci privat lama dan simpan sebagai PEM."""
    kunci = muat_kunci(path_privat, passphrase)
    tujuan = Path(path_keluar) if path_keluar else path_publik(path_privat)
    return simpan_kunci_publik(kunci, tujuan, timpa=timpa)


def simpan_kunci_publik(kunci, path, timpa: bool = False) -> Path:
    """Simpan kunci publik dari objek kunci publik/privat sebagai PEM."""
    path = Path(path)
    if path.exists() and not timpa:
        raise FileExistsError(f"File kunci publik sudah ada: {path}")

    path.parent.mkdir(parents=True, exist_ok=True)
    pem = _kunci_publik(kunci).public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _tulis_atomik(path, pem, 0o644)
    return path


def fingerprint_sha256(kunci) -> str:
    """Fingerprint SHA-256 dari kunci publik (baik objek publik/privat)."""
    der = _kunci_publik(kunci).public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def format_fingerprint(fingerprint_hex: str) -> str:
    """Ubah hash hex menjadi format ``AB:CD:EF:...`` agar mudah dibaca."""
    huruf = fingerprint_hex.upper()
    return ":".join(huruf[i : i + 2] for i in range(0, len(huruf), 2))
