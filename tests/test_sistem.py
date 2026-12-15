"""Tes otomatis sistem enkripsi berkas (unittest).

Jalankan dari akar proyek:

    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import crypto_engine as mesin  # noqa: E402
import key_manager  # noqa: E402
import metadata  # noqa: E402
from errors import (  # noqa: E402
    FormatTidakValid,
    IntegritasGagal,
    KunciTidakValid,
    PassphraseSalah,
    UkuranTerlaluBesar,
)


class SistemEnkripsiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp_akar = tempfile.TemporaryDirectory()
        cls.akar = Path(cls._tmp_akar.name)
        cls.kunci_path = cls.akar / "kunci.pem"
        cls.publik_path = cls.akar / "kunci.pub.pem"
        cls.passphrase = "passphrase-uji-123"
        cls.kunci = key_manager.buat_kunci(cls.kunci_path, cls.passphrase)
        cls.kunci_publik = key_manager.muat_kunci_publik(cls.publik_path)

    @classmethod
    def tearDownClass(cls):
        cls._tmp_akar.cleanup()

    def _folder(self) -> Path:
        return Path(tempfile.mkdtemp(dir=self.akar))

    # ------------------------------------------------------------------
    # Kunci
    # ------------------------------------------------------------------

    def test_pasangan_kunci_dibuat(self):
        self.assertTrue(self.kunci_path.is_file())
        self.assertTrue(self.publik_path.is_file())

        privat = self.kunci_path.read_text()
        publik = self.publik_path.read_text()
        self.assertTrue(
            privat.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
        )
        self.assertTrue(publik.startswith("-----BEGIN PUBLIC KEY-----"))
        self.assertNotIn("PRIVATE", publik)

        mode_privat = self.kunci_path.stat().st_mode & 0o777
        mode_publik = self.publik_path.stat().st_mode & 0o777
        self.assertEqual(mode_privat, 0o600)
        self.assertEqual(mode_publik, 0o644)

    def test_fingerprint_publik_dan_privat_sama(self):
        self.assertEqual(
            key_manager.fingerprint_sha256(self.kunci),
            key_manager.fingerprint_sha256(self.kunci_publik),
        )

    def test_file_kunci_privat_terlindungi_passphrase(self):
        with self.assertRaises(PassphraseSalah):
            key_manager.muat_kunci(self.kunci_path, "")

    def test_passphrase_salah_ditolak(self):
        with self.assertRaises(PassphraseSalah):
            key_manager.muat_kunci(self.kunci_path, "passphrase-keliru")

    def test_passphrase_terlalu_pendek_ditolak(self):
        with self.assertRaises(KunciTidakValid):
            key_manager.buat_kunci(self._folder() / "pendek.pem", "123")

    def test_fingerprint_konsisten(self):
        kunci_lagi = key_manager.muat_kunci(self.kunci_path, self.passphrase)
        self.assertEqual(
            key_manager.fingerprint_sha256(self.kunci),
            key_manager.fingerprint_sha256(kunci_lagi),
        )

    def test_muat_kunci_publik_menolak_kunci_privat(self):
        with self.assertRaises(KunciTidakValid):
            key_manager.muat_kunci_publik(self.kunci_path)

    def test_path_publik(self):
        self.assertEqual(
            key_manager.path_publik("kunci.pem"),
            Path("kunci.pub.pem"),
        )
        self.assertEqual(
            key_manager.path_publik("data.pem"),
            Path("data.pub.pem"),
        )
        self.assertEqual(
            key_manager.path_publik("data.key"),
            Path("data.key.pub.pem"),
        )

    def test_ekspor_publik_dari_privat_lama(self):
        folder = self._folder()
        tujuan = folder / "lama.pub.pem"
        hasil = key_manager.ekspor_kunci_publik(
            self.kunci_path, self.passphrase, path_keluar=tujuan
        )
        self.assertEqual(hasil, tujuan)
        self.assertEqual(
            key_manager.fingerprint_sha256(
                key_manager.muat_kunci_publik(tujuan)
            ),
            key_manager.fingerprint_sha256(self.kunci),
        )

    def test_tidak_menimpa_pasangan_kunci(self):
        folder = self._folder()
        privat = folder / "baru.pem"
        key_manager.buat_kunci(privat, "passphrase-baru-123")
        with self.assertRaises(FileExistsError):
            key_manager.buat_kunci(privat, "passphrase-baru-123")

    # ------------------------------------------------------------------
    # Roundtrip
    # ------------------------------------------------------------------

    def test_roundtrip_berkas_teks(self):
        folder = self._folder()
        asli = folder / "catatan.txt"
        asli.write_text("Halo dunia!\n" * 5000, encoding="utf-8")
        enc = folder / "catatan.txt.enc"
        hasil_enc = mesin.enkripsi_berkas(asli, enc, self.kunci_publik)

        self.assertTrue(enc.is_file())
        self.assertEqual(hasil_enc.ukuran_bytes, asli.stat().st_size)
        self.assertGreater(hasil_enc.durasi_detik, 0)
        self.assertGreater(hasil_enc.throughput_mbps, 0)

        hasil_dek = folder / "hasil.txt"
        mesin.dekripsi_berkas(enc, hasil_dek, self.kunci)
        self.assertEqual(
            hasil_dek.read_bytes(), asli.read_bytes(), "isi hasil dekripsi berbeda"
        )

    def test_enkripsi_dengan_objek_privat_tetap_dinormalisasi(self):
        folder = self._folder()
        asli = folder / "normal.txt"
        asli.write_text("normalisasi kunci", encoding="utf-8")
        enc = folder / "normal.txt.enc"
        mesin.enkripsi_berkas(asli, enc, self.kunci)

        hasil = folder / "normal.hasil"
        mesin.dekripsi_berkas(enc, hasil, self.kunci)
        self.assertEqual(hasil.read_bytes(), asli.read_bytes())

    def test_roundtrip_berkas_biner_10mb(self):
        folder = self._folder()
        data = os.urandom(10 * 1024 * 1024)
        asli = folder / "besar.bin"
        asli.write_bytes(data)
        enc = folder / "besar.bin.enc"
        mesin.enkripsi_berkas(asli, enc, self.kunci_publik)

        hasil = folder / "besar.bin.hasil"
        mesin.dekripsi_berkas(enc, hasil, self.kunci)
        self.assertEqual(hasil.stat().st_size, len(data))
        self.assertEqual(hasil.read_bytes(), data)

    def test_berkas_kosong(self):
        folder = self._folder()
        asli = folder / "kosong.txt"
        asli.write_bytes(b"")
        enc = folder / "kosong.txt.enc"
        hasil_enc = mesin.enkripsi_berkas(asli, enc, self.kunci_publik)
        self.assertEqual(hasil_enc.ukuran_bytes, 0)

        hasil = folder / "kosong.hasil"
        mesin.dekripsi_berkas(enc, hasil, self.kunci)
        self.assertEqual(hasil.read_bytes(), b"")

    def _berkas_ukuran(self, path: Path, ukuran: int) -> None:
        """Buat berkas sparse dengan ukuran tepat ``ukuran`` byte."""
        with open(path, "wb") as berkas:
            berkas.truncate(ukuran)

    def test_berkas_melebihi_batas_ditolak(self):
        folder = self._folder()
        asli = folder / "terlalu-besar.bin"
        self._berkas_ukuran(asli, mesin.BATAS_UKURAN_BYTES + 1)
        enc = folder / "terlalu-besar.bin.enc"

        with self.assertRaises(UkuranTerlaluBesar):
            mesin.enkripsi_berkas(asli, enc, self.kunci_publik)

        self.assertFalse(enc.exists(), "berkas .enc tidak boleh terbentuk")

    def test_berkas_tepat_batas_diterima(self):
        folder = self._folder()
        asli = folder / "pas-batas.bin"
        self._berkas_ukuran(asli, mesin.BATAS_UKURAN_BYTES)
        enc = folder / "pas-batas.bin.enc"

        hasil = mesin.enkripsi_berkas(asli, enc, self.kunci_publik)
        self.assertEqual(hasil.ukuran_bytes, mesin.BATAS_UKURAN_BYTES)
        self.assertTrue(enc.is_file())

    # ------------------------------------------------------------------
    # Integritas & kunci
    # ------------------------------------------------------------------

    def test_berkas_diubah_ditolak(self):
        folder = self._folder()
        asli = folder / "rahasia.bin"
        asli.write_bytes(os.urandom(4096))
        enc = folder / "rahasia.bin.enc"
        mesin.enkripsi_berkas(asli, enc, self.kunci_publik)

        data = bytearray(enc.read_bytes())
        posisi = len(data) // 2
        data[posisi] ^= 0xFF
        enc.write_bytes(bytes(data))

        hasil = folder / "rahasia.hasil"
        with self.assertRaises(IntegritasGagal):
            mesin.dekripsi_berkas(enc, hasil, self.kunci)
        self.assertFalse(hasil.exists(), "berkas setengah jadi harus dihapus")

    def test_header_diubah_ditolak(self):
        folder = self._folder()
        asli = folder / "data.txt"
        asli.write_text("isi data", encoding="utf-8")
        enc = folder / "data.txt.enc"
        mesin.enkripsi_berkas(asli, enc, self.kunci_publik)

        data = bytearray(enc.read_bytes())
        # Offset 8 (magic) + 6 (versi/flag/bit/panjang nama) = awal nama.
        data[14] = ord("x") if data[14] != ord("x") else ord("y")
        enc.write_bytes(bytes(data))

        with self.assertRaises(IntegritasGagal):
            mesin.dekripsi_berkas(enc, folder / "hasil.txt", self.kunci)

    def test_kunci_berbeda_ditolak(self):
        folder = self._folder()
        kunci_lain = key_manager.buat_kunci(
            folder / "lain.pem", "passphrase-lain-456", bit=2048
        )
        asli = folder / "data.txt"
        asli.write_text("data uji", encoding="utf-8")
        enc = folder / "data.txt.enc"
        mesin.enkripsi_berkas(asli, enc, self.kunci_publik)

        with self.assertRaises(KunciTidakValid):
            mesin.dekripsi_berkas(enc, folder / "hasil.txt", kunci_lain)

    def test_berkas_bukan_enc_ditolak(self):
        folder = self._folder()
        palsu = folder / "palsu.enc"
        palsu.write_bytes(b"bukan berkas terenkripsi" * 10)
        with self.assertRaises(FormatTidakValid):
            mesin.dekripsi_berkas(palsu, folder / "hasil.txt", self.kunci)

    def test_tidak_menimpa_tujuan(self):
        folder = self._folder()
        asli = folder / "x.txt"
        asli.write_text("x", encoding="utf-8")
        enc = folder / "x.txt.enc"
        enc.write_bytes(b"jangan ditimpa")
        with self.assertRaises(FileExistsError):
            mesin.enkripsi_berkas(asli, enc, self.kunci_publik)

    # ------------------------------------------------------------------
    # Metadata, log, header
    # ------------------------------------------------------------------

    def test_info_header(self):
        folder = self._folder()
        asli = folder / "info.txt"
        asli.write_text("abc", encoding="utf-8")
        enc = folder / "info.txt.enc"
        mesin.enkripsi_berkas(asli, enc, self.kunci_publik)

        info = mesin.baca_info_berkas(enc)
        self.assertEqual(info["nama"], "info.txt")
        self.assertEqual(info["ukuran"], 3)
        self.assertEqual(info["bit"], 3072)
        self.assertEqual(info["chunk"], mesin.CHUNK_DEFAULT)
        self.assertGreater(info["durasi_enkripsi"], 0)

    def test_nama_asli_header_mengikuti_nama_sebenarnya(self):
        folder = self._folder()
        asli = folder / "salinan-sementara"
        asli.write_text("isi", encoding="utf-8")
        enc = folder / "hasil.enc"
        mesin.enkripsi_berkas(
            asli, enc, self.kunci_publik, nama_asli="../../laporan asli.txt"
        )

        info = mesin.baca_info_berkas(enc)
        self.assertEqual(info["nama"], "laporan asli.txt")

        hasil = folder / "pulih.txt"
        mesin.dekripsi_berkas(enc, hasil, self.kunci)
        self.assertEqual(hasil.read_text(encoding="utf-8"), "isi")

    def test_metadata_dan_log_diperbarui(self):
        folder = self._folder()
        asli = folder / "catatan.txt"
        asli.write_text("isi catatan\n" * 100, encoding="utf-8")
        enc = folder / "catatan.txt.enc"
        meta_path = metadata.path_meta_default(enc)
        log_path = folder / "riwayat.log"

        mesin.enkripsi_berkas(
            asli,
            enc,
            self.kunci_publik,
            path_meta=str(meta_path),
            path_log=str(log_path),
        )
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        self.assertIn("enkripsi", data)
        self.assertGreater(data["enkripsi"]["durasi_detik"], 0)
        self.assertEqual(data["berkas"]["nama_asli"], "catatan.txt")
        self.assertEqual(
            data["berkas"]["algoritma"]["kunci"], "RSA-3072-OAEP-SHA256"
        )

        hasil = folder / "catatan.hasil"
        mesin.dekripsi_berkas(
            enc,
            hasil,
            self.kunci,
            path_meta=str(meta_path),
            path_log=str(log_path),
        )
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        self.assertIn("dekripsi", data)
        self.assertGreater(data["dekripsi"]["durasi_detik"], 0)
        self.assertIn("enkripsi", data, "metadata enkripsi tidak boleh hilang")

        log = log_path.read_text(encoding="utf-8")
        self.assertIn("ENKRIPSI", log)
        self.assertIn("DEKRIPSI", log)
        self.assertNotIn(self.passphrase, log)

    def test_metadata_dibuat_saat_dekripsi_tanpa_meta(self):
        folder = self._folder()
        asli = folder / "tanpa_meta.txt"
        asli.write_text("halo", encoding="utf-8")
        enc = folder / "tanpa_meta.txt.enc"
        mesin.enkripsi_berkas(asli, enc, self.kunci_publik)

        meta_path = metadata.path_meta_default(enc)
        self.assertFalse(meta_path.exists())

        hasil = folder / "tanpa_meta.hasil"
        mesin.dekripsi_berkas(enc, hasil, self.kunci, path_meta=str(meta_path))
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        self.assertIn("dekripsi", data)
        self.assertGreater(data["dekripsi"]["durasi_detik"], 0)

    # ------------------------------------------------------------------
    # Hapus berkas asli (opsional)
    # ------------------------------------------------------------------

    def test_hapus_asli_setelah_verifikasi(self):
        folder = self._folder()
        asli = folder / "akan_dihapus.bin"
        asli.write_bytes(os.urandom(2048))
        enc = folder / "akan_dihapus.bin.enc"
        mesin.enkripsi_berkas(asli, enc, self.kunci_publik)

        mesin.hapus_asli_setelah_verifikasi(str(asli), str(enc), self.kunci)
        self.assertFalse(asli.exists())
        self.assertTrue(enc.exists())

        hasil = folder / "pulih.bin"
        mesin.dekripsi_berkas(enc, hasil, self.kunci)
        self.assertEqual(hasil.stat().st_size, 2048)

    def test_hapus_asli_tidak_jalan_jika_verifikasi_gagal(self):
        folder = self._folder()
        asli = folder / "aman.bin"
        asli.write_bytes(os.urandom(1024))
        enc = folder / "aman.bin.enc"
        mesin.enkripsi_berkas(asli, enc, self.kunci_publik)

        data = bytearray(enc.read_bytes())
        data[-1] ^= 0x01  # rusakkan tag
        enc.write_bytes(bytes(data))

        with self.assertRaises(IntegritasGagal):
            mesin.hapus_asli_setelah_verifikasi(str(asli), str(enc), self.kunci)
        self.assertTrue(
            asli.exists(), "berkas asli tidak boleh dihapus saat verifikasi gagal"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
