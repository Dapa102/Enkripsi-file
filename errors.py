"""Kumpulan exception khusus agar pesan kesalahan konsisten di CLI dan GUI."""


class KesalahanSistemEnkripsi(Exception):
    """Kesalahan dasar yang aman ditampilkan langsung ke pengguna."""


class KunciTidakValid(KesalahanSistemEnkripsi):
    """File kunci tidak ditemukan, rusak, atau bukan kunci privat RSA."""


class PassphraseSalah(KunciTidakValid):
    """Passphrase yang dimasukkan tidak dapat membuka file kunci."""


class UkuranTerlaluBesar(KesalahanSistemEnkripsi):
    """Berkas masukan melebihi batas ukuran yang diizinkan."""


class FormatTidakValid(KesalahanSistemEnkripsi):
    """File .enc tidak memiliki struktur yang diharapkan."""


class IntegritasGagal(KesalahanSistemEnkripsi):
    """Verifikasi GCM/SHA-256 gagal: file diubah, terpotong, atau kunci salah."""
