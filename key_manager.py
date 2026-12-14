"""Pembuatan dan pemuatan kunci RSA dalam file PEM yang dilindungi passphrase."""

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


def buat_kunci(path, passphrase: str, bit: int = BIT_DEFAULT, timpa: bool = False):
    """Buat kunci RSA baru dan simpan ke ``path`` sebagai PEM terenkripsi.

    Mengembalikan objek kunci privat. File ditulis secara atomik dan
    diberi izin 0600 agar hanya pemilik yang dapat membacanya.
    """
    _validasi_passphrase(passphrase)
    if bit not in BIT_DIDUKUNG:
        raise KunciTidakValid(
            "Ukuran kunci harus salah satu dari: "
            + ", ".join(str(b) for b in BIT_DIDUKUNG)
        )

    path = Path(path)
    if path.exists() and not timpa:
        raise FileExistsError(f"File kunci sudah ada: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)

    kunci = rsa.generate_private_key(public_exponent=65537, key_size=bit)
    pem = kunci.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            passphrase.encode("utf-8")
        ),
    )

    fd, sementara = tempfile.mkstemp(dir=str(path.parent), prefix=path.name, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as berkas:
            berkas.write(pem)
            berkas.flush()
            os.fsync(berkas.fileno())
        os.chmod(sementara, 0o600)
        os.replace(sementara, path)
    finally:
        if os.path.exists(sementara):
            try:
                os.remove(sementara)
            except OSError:
                pass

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
            "Sistem ini membutuhkan kunci yang dilindungi passphrase."
        )
    except ValueError:
        raise PassphraseSalah("Passphrase salah atau file kunci rusak.")

    if not isinstance(kunci, rsa.RSAPrivateKey):
        raise KunciTidakValid("File PEM bukan kunci privat RSA.")
    return kunci


def fingerprint_sha256(kunci) -> str:
    """Fingerprint SHA-256 dari kunci publik (DER SubjectPublicKeyInfo)."""
    der = kunci.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def format_fingerprint(fingerprint_hex: str) -> str:
    """Ubah hash hex menjadi format ``AB:CD:EF:...`` agar mudah dibaca."""
    huruf = fingerprint_hex.upper()
    return ":".join(huruf[i : i + 2] for i in range(0, len(huruf), 2))
