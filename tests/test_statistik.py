"""Tes pembacaan log dan pemindaian folder untuk dashboard."""

from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import date, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import statistik  # noqa: E402

CONTOH_LOG = """\
2026-12-14T20:03:52+07:00 | ENKRIPSI | contoh.txt -> contoh.txt.enc | 34 B | 0.001 detik | 0.03 MB/s
2026-12-14T20:10:26+07:00 | DEKRIPSI | contoh.txt.enc -> contoh.txt | 34 B | 0.000 detik | 0.21 MB/s
2026-12-15T07:44:09+07:00 | ENKRIPSI | nama | aneh.mp3 -> nama | aneh.mp3.enc | 301.97 KB | 0.004 detik | 82.15 MB/s
2026-12-15T09:04:40+07:00 | HAPUS-ASLI | icikiriwr.png (salinan server) | 6.08 KB | - | -
baris rusak tanpa pemisah
2026-12-15T09:07:23+07:00 | DEKRIPSI | icikiriwr.png.enc -> icikiriwr.png | 1.00 MB | 0.002 detik | 14.45 MB/s
"""


class StatistikTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.akar = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_parse_baris(self):
        baris = statistik.parse_baris(
            "2026-12-15T07:44:09+07:00 | ENKRIPSI | a.txt -> a.txt.enc | "
            "301.97 KB | 0.004 detik | 82.15 MB/s"
        )
        self.assertIsNotNone(baris)
        self.assertEqual(baris.aksi, "ENKRIPSI")
        self.assertEqual(baris.keterangan, "a.txt -> a.txt.enc")
        self.assertAlmostEqual(baris.ukuran_bytes, int(301.97 * 1024), delta=2)
        self.assertAlmostEqual(baris.durasi_detik, 0.004)
        self.assertAlmostEqual(baris.throughput_mbps, 82.15)

    def test_parse_nilai_kosong(self):
        baris = statistik.parse_baris(
            "2026-12-15T09:04:40+07:00 | HAPUS-ASLI | x | 6.08 KB | - | -"
        )
        self.assertIsNotNone(baris)
        self.assertIsNone(baris.durasi_detik)
        self.assertIsNone(baris.throughput_mbps)

    def test_parse_baris_rusak(self):
        self.assertIsNone(statistik.parse_baris("bukan log"))
        self.assertIsNone(
            statistik.parse_baris("waktu-salah | ENKRIPSI | x | 1 B | - | -")
        )

    def test_baca_riwayat_toleran(self):
        path = self.akar / "riwayat.log"
        path.write_text(CONTOH_LOG, encoding="utf-8")
        riwayat = statistik.baca_riwayat(path)
        self.assertEqual(len(riwayat), 5)
        self.assertEqual(riwayat[0].aksi, "ENKRIPSI")

    def test_baca_riwayat_tidak_ada(self):
        self.assertEqual(statistik.baca_riwayat(self.akar / "tidak.log"), [])

    def test_ringkas_riwayat(self):
        path = self.akar / "riwayat.log"
        path.write_text(CONTOH_LOG, encoding="utf-8")
        riwayat = statistik.baca_riwayat(path)
        ringkas = statistik.ringkas_riwayat(riwayat)

        self.assertEqual(ringkas["total_operasi"], 5)
        self.assertEqual(ringkas["per_aksi"]["ENKRIPSI"], 2)
        self.assertEqual(ringkas["per_aksi"]["DEKRIPSI"], 2)
        self.assertEqual(ringkas["per_aksi"]["HAPUS-ASLI"], 1)
        self.assertIn("2026-12-14", ringkas["harian"])
        self.assertEqual(ringkas["harian"]["2026-12-14"]["ENKRIPSI"], 1)
        self.assertEqual(len(ringkas["berkas_terbesar"]), 5)
        self.assertAlmostEqual(
            ringkas["throughput_rata_rata"]["DEKRIPSI"], (0.21 + 14.45) / 2
        )

    def test_saring_riwayat(self):
        path = self.akar / "riwayat.log"
        path.write_text(CONTOH_LOG, encoding="utf-8")
        riwayat = statistik.baca_riwayat(path)

        hanya_enkripsi = statistik.saring_riwayat(riwayat, aksi={"ENKRIPSI"})
        self.assertEqual(len(hanya_enkripsi), 2)

        tanggal = statistik.saring_riwayat(
            riwayat,
            mulai=date(2026, 12, 15),
            sampai=date(2026, 12, 15),
        )
        self.assertEqual(len(tanggal), 3)

        cari = statistik.saring_riwayat(riwayat, cari="contoh")
        self.assertEqual(len(cari), 2)

    def test_pindai_keluaran(self):
        folder = self.akar / "keluaran"
        folder.mkdir()
        (folder / "data.txt.enc").write_bytes(b"x" * 100)
        (folder / "data.txt.enc.meta.json").write_text("{}", encoding="utf-8")
        (folder / "lama.enc.laporan.html").write_text("laporan", encoding="utf-8")
        (folder / "hasil.txt").write_bytes(b"y" * 10)

        berkas = statistik.pindai_keluaran(folder)
        nama = {item.nama for item in berkas}
        self.assertEqual(
            nama, {"data.txt.enc", "data.txt.enc.meta.json", "hasil.txt"}
        )
        enc = next(item for item in berkas if item.nama == "data.txt.enc")
        self.assertTrue(enc.punya_meta)
        self.assertEqual(enc.nama_pasangan, "data.txt.enc.meta.json")

        ringkas = statistik.ringkas_keluaran(berkas)
        self.assertEqual(ringkas["jumlah_terenkripsi"], 1)
        self.assertEqual(ringkas["jumlah_metadata"], 1)
        self.assertEqual(ringkas["tanpa_metadata"], 0)

    def test_tanggal_terakhir(self):
        self.assertIsNone(statistik.tanggal_terakhir([]))
        path = self.akar / "riwayat.log"
        path.write_text(CONTOH_LOG, encoding="utf-8")
        self.assertEqual(
            statistik.tanggal_terakhir(statistik.baca_riwayat(path)),
            date(2026, 12, 15),
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
