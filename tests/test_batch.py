"""Tes persiapan batch: banyak berkas, ZIP, batas ukuran, dan dedupe nama."""

from __future__ import annotations

import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import batch_input  # noqa: E402
import crypto_engine as mesin  # noqa: E402


class BatchInputTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.akar = Path(self._tmp.name)
        self.kerja = self.akar / "kerja"

    def tearDown(self):
        self._tmp.cleanup()

    def _buat(self, nama: str, isi: bytes) -> Path:
        path = self.akar / nama
        path.write_bytes(isi)
        return path

    def _buat_zip(self, nama: str, entri: dict[str, bytes]) -> Path:
        path = self.akar / nama
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as arsip:
            for nama_entri, isi in entri.items():
                arsip.writestr(nama_entri, isi)
        return path

    # ------------------------------------------------------------------
    # Berkas biasa
    # ------------------------------------------------------------------

    def test_berkas_biasa_disalin_ke_folder_kerja(self):
        sumber = self._buat("catatan.txt", b"halo")
        hasil = batch_input.siapkan_masukan(
            [("catatan.txt", sumber)], self.kerja
        )
        self.assertEqual(len(hasil), 1)
        item = hasil[0]
        self.assertEqual(item.nama, "catatan.txt")
        self.assertEqual(item.ukuran, 4)
        self.assertEqual(item.path.read_bytes(), b"halo")
        self.assertEqual(item.folder_keluar, self.akar)
        self.assertEqual(item.sumber_asli, sumber)

    def test_berkas_melebihi_batas_membatalkan_batch(self):
        kecil = self._buat("kecil.txt", b"ok")
        besar = self.akar / "besar.bin"
        with open(besar, "wb") as berkas:
            berkas.truncate(mesin.BATAS_UKURAN_BYTES + 1)

        with self.assertRaises(batch_input.KesalahanBatch) as konteks:
            batch_input.siapkan_masukan(
                [("kecil.txt", kecil), ("besar.bin", besar)], self.kerja
            )
        self.assertIn("Seluruh batch dibatalkan", str(konteks.exception))

    def test_batas_item_dapat_dinaikkan(self):
        besar = self.akar / "besar.bin"
        with open(besar, "wb") as berkas:
            berkas.truncate(mesin.BATAS_UKURAN_BYTES + 1024)

        hasil = batch_input.siapkan_masukan(
            [("besar.bin", besar)],
            self.kerja,
            batas_item=mesin.BATAS_UKURAN_BYTES + 2048,
        )
        self.assertEqual(len(hasil), 1)

    # ------------------------------------------------------------------
    # ZIP
    # ------------------------------------------------------------------

    def test_zip_diekstrak_dan_nama_dipadatkan(self):
        arsip = self._buat_zip(
            "arsip.zip",
            {
                "folder/a.txt": b"aaa",
                "folder/lain/b.txt": b"bbbb",
            },
        )
        hasil = batch_input.siapkan_masukan([("arsip.zip", arsip)], self.kerja)
        self.assertEqual([item.nama for item in hasil], ["a.txt", "b.txt"])
        self.assertEqual(hasil[0].path.read_bytes(), b"aaa")
        self.assertEqual(hasil[1].path.read_bytes(), b"bbbb")
        self.assertEqual(hasil[0].folder_keluar, arsip.parent)
        self.assertIsNone(hasil[0].sumber_asli)
        self.assertEqual(hasil[0].asal, "arsip.zip")

    def test_nama_duplikat_dalam_zip_diberi_akhiran(self):
        arsip = self._buat_zip(
            "dobel.zip",
            {"x/data.txt": b"1", "y/data.txt": b"2"},
        )
        hasil = batch_input.siapkan_masukan([("dobel.zip", arsip)], self.kerja)
        self.assertEqual(
            [item.nama for item in hasil], ["data.txt", "data (1).txt"]
        )

    def test_nama_duplikat_antar_unggahan_diberi_akhiran(self):
        satu = self._buat("satu.txt", b"1")
        dua = self._buat("dua.txt", b"2")
        hasil = batch_input.siapkan_masukan(
            [("sama.txt", satu), ("sama.txt", dua)], self.kerja
        )
        self.assertEqual([item.nama for item in hasil], ["sama.txt", "sama (1).txt"])

    def test_zip_slip_disanitasi(self):
        arsip = self._buat_zip(
            "jahat.zip", {"../../evil.txt": b"jahat", "..\\..\\evil2.txt": b"x"}
        )
        hasil = batch_input.siapkan_masukan([("jahat.zip", arsip)], self.kerja)
        self.assertEqual([item.nama for item in hasil], ["evil.txt", "evil2.txt"])
        self.assertFalse((self.akar.parent / "evil.txt").exists())

    def test_zip_dengan_total_isi_melebihi_batas_ditolak(self):
        path = self.akar / "bomb.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as arsip:
            with arsip.open("besar.bin", "w") as entri:
                for _ in range(21):
                    entri.write(b"\x00" * (1024 * 1024))

        with self.assertRaises(batch_input.KesalahanBatch) as konteks:
            batch_input.siapkan_masukan([("bomb.zip", path)], self.kerja)
        self.assertIn("Total isi ZIP", str(konteks.exception))

    def test_zip_berpassword_ditolak(self):
        arsip = self._buat_zip("rahasia.zip", {"data.txt": b"isi"})
        data = bytearray(arsip.read_bytes())
        indeks = data.find(b"PK\x01\x02")
        self.assertGreaterEqual(indeks, 0)
        data[indeks + 8] |= 0x01  # bit flag enkripsi pada central directory
        arsip.write_bytes(bytes(data))

        with self.assertRaises(batch_input.KesalahanBatch) as konteks:
            batch_input.siapkan_masukan([("rahasia.zip", arsip)], self.kerja)
        self.assertIn("password", str(konteks.exception))

    def test_zip_kosong_ditolak(self):
        arsip = self._buat_zip("kosong.zip", {})
        with self.assertRaises(batch_input.KesalahanBatch):
            batch_input.siapkan_masukan([("kosong.zip", arsip)], self.kerja)

    def test_berkas_zip_palsu_ditolak(self):
        palsu = self._buat("palsu.zip", b"bukan zip")
        with self.assertRaises(batch_input.KesalahanBatch) as konteks:
            batch_input.siapkan_masukan([("palsu.zip", palsu)], self.kerja)
        self.assertIn("bukan arsip ZIP", str(konteks.exception))

    # ------------------------------------------------------------------
    # Utilitas nama
    # ------------------------------------------------------------------

    def test_nama_aman(self):
        self.assertEqual(batch_input.nama_aman("../../etc/passwd"), "passwd")
        self.assertEqual(batch_input.nama_aman("..\\..\\a.txt"), "a.txt")
        self.assertEqual(batch_input.nama_aman("..", "berkas"), "berkas")
        self.assertEqual(batch_input.nama_aman(""), "berkas")

    def test_nama_unik(self):
        dipakai: set[str] = set()
        self.assertEqual(batch_input.nama_unik("a.txt", dipakai), "a.txt")
        self.assertEqual(batch_input.nama_unik("a.txt", dipakai), "a (1).txt")
        self.assertEqual(batch_input.nama_unik("a.txt", dipakai), "a (2).txt")
        self.assertEqual(batch_input.nama_unik("a (1).txt", dipakai), "a (1) (1).txt")


if __name__ == "__main__":
    unittest.main(verbosity=2)
