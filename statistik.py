"""Pembacaan dan agregasi data untuk dashboard.

Sumber data hanya berkas yang sudah ada: ``riwayat.log`` dan isi folder
``keluaran/``. Tidak ada dependensi Streamlit di sini agar mudah diuji.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

AKSI_ENKRIPSI = "ENKRIPSI"
AKSI_DEKRIPSI = "DEKRIPSI"
AKSI_HAPUS = "HAPUS-ASLI"

_SATUAN = {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}
_RE_UKURAN = re.compile(r"^([0-9]+(?:\.[0-9]+)?)\s*(B|KB|MB|GB|TB)$")
_RE_DURASI = re.compile(r"^([0-9]+(?:\.[0-9]+)?)\s*detik$")
_RE_THROUGHPUT = re.compile(r"^([0-9]+(?:\.[0-9]+)?)\s*MB/s$")


@dataclass(frozen=True)
class BarisRiwayat:
    waktu: datetime
    aksi: str
    keterangan: str
    ukuran_bytes: int
    durasi_detik: float | None
    throughput_mbps: float | None
    mentah: str


@dataclass(frozen=True)
class BerkasKeluaran:
    nama: str
    path: Path
    ukuran: int
    diubah: datetime
    jenis: str
    punya_meta: bool = False
    nama_pasangan: str | None = None


def _parse_ukuran(teks: str) -> int | None:
    cocok = _RE_UKURAN.match(teks.strip())
    if not cocok:
        return None
    return int(float(cocok.group(1)) * _SATUAN[cocok.group(2)])


def _parse_durasi(teks: str) -> float | None:
    teks = teks.strip()
    if teks == "-":
        return None
    cocok = _RE_DURASI.match(teks)
    return float(cocok.group(1)) if cocok else None


def _parse_throughput(teks: str) -> float | None:
    teks = teks.strip()
    if teks == "-":
        return None
    cocok = _RE_THROUGHPUT.match(teks)
    return float(cocok.group(1)) if cocok else None


def parse_baris(baris: str) -> BarisRiwayat | None:
    """Ubah satu baris log menjadi :class:`BarisRiwayat` (atau ``None``)."""
    bagian = baris.strip().split(" | ")
    if len(bagian) < 6:
        return None

    # Keterangan bisa mengandung " | " karena nama berkas bebas; tiga kolom
    # terakhir selalu ukuran, durasi, dan throughput.
    waktu_teks = bagian[0]
    aksi = bagian[1].strip()
    keterangan = " | ".join(bagian[2:-3]).strip()
    ukuran_teks, durasi_teks, throughput_teks = bagian[-3:]

    try:
        waktu = datetime.fromisoformat(waktu_teks.strip())
    except ValueError:
        return None

    ukuran = _parse_ukuran(ukuran_teks)
    if ukuran is None or not aksi:
        return None

    return BarisRiwayat(
        waktu=waktu,
        aksi=aksi,
        keterangan=keterangan,
        ukuran_bytes=ukuran,
        durasi_detik=_parse_durasi(durasi_teks),
        throughput_mbps=_parse_throughput(throughput_teks),
        mentah=baris.rstrip("\n"),
    )


def baca_riwayat(path) -> list[BarisRiwayat]:
    """Baca ``riwayat.log`` dengan toleran terhadap baris rusak."""
    path = Path(path)
    if not path.is_file():
        return []

    hasil: list[BarisRiwayat] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as berkas:
            for baris in berkas:
                if not baris.strip():
                    continue
                terurai = parse_baris(baris)
                if terurai is not None:
                    hasil.append(terurai)
    except OSError:
        return []
    return hasil


def saring_riwayat(entries, mulai=None, sampai=None, aksi=None, cari=None):
    """Saring riwayat berdasarkan tanggal, jenis aksi, dan kata kunci."""
    hasil = []
    for baris in entries:
        tanggal = baris.waktu.date()
        if mulai is not None and tanggal < mulai:
            continue
        if sampai is not None and tanggal > sampai:
            continue
        if aksi and baris.aksi not in aksi:
            continue
        if cari and cari.lower() not in baris.keterangan.lower():
            continue
        hasil.append(baris)
    return hasil


def ringkas_riwayat(entries) -> dict:
    """Hitung angka-angka ringkasan dari daftar :class:`BarisRiwayat`."""
    per_aksi = Counter()
    byte_aksi = defaultdict(int)
    durasi = defaultdict(list)
    throughput = defaultdict(list)
    harian = defaultdict(Counter)
    harian_byte = defaultdict(lambda: defaultdict(int))

    for baris in entries:
        per_aksi[baris.aksi] += 1
        byte_aksi[baris.aksi] += baris.ukuran_bytes
        if baris.durasi_detik is not None:
            durasi[baris.aksi].append(baris.durasi_detik)
        if baris.throughput_mbps is not None:
            throughput[baris.aksi].append(baris.throughput_mbps)
        kunci_hari = baris.waktu.date().isoformat()
        harian[kunci_hari][baris.aksi] += 1
        harian_byte[kunci_hari][baris.aksi] += baris.ukuran_bytes

    def rata_rata(nilai: dict[str, list[float]]) -> dict[str, float]:
        return {
            aksi: sum(daftar) / len(daftar)
            for aksi, daftar in nilai.items()
            if daftar
        }

    return {
        "total_operasi": len(entries),
        "per_aksi": dict(per_aksi),
        "byte_aksi": dict(byte_aksi),
        "durasi_rata_rata": rata_rata(durasi),
        "throughput_rata_rata": rata_rata(throughput),
        "harian": {hari: dict(nilai) for hari, nilai in sorted(harian.items())},
        "harian_byte": {
            hari: dict(nilai) for hari, nilai in sorted(harian_byte.items())
        },
        "berkas_terbesar": sorted(
            entries, key=lambda baris: baris.ukuran_bytes, reverse=True
        )[:5],
    }


def pindai_keluaran(folder) -> list[BerkasKeluaran]:
    """Daftar berkas di folder keluaran, terbaru lebih dahulu."""
    folder = Path(folder)
    if not folder.is_dir():
        return []

    hasil: list[BerkasKeluaran] = []
    for path in folder.iterdir():
        if not path.is_file():
            continue
        if path.name.lower().endswith(".laporan.html"):
            # Laporan HTML dari versi lama diabaikan.
            continue
        if path.name.lower().endswith(".pem"):
            # Kunci publik/privat tidak ditampilkan sebagai hasil operasi.
            continue

        stat = path.stat()
        nama = path.name
        if nama.endswith(".enc"):
            jenis = "terenkripsi"
            meta = Path(str(path) + ".meta.json")
            hasil.append(
                BerkasKeluaran(
                    nama=nama,
                    path=path,
                    ukuran=stat.st_size,
                    diubah=datetime.fromtimestamp(stat.st_mtime),
                    jenis=jenis,
                    punya_meta=meta.is_file(),
                    nama_pasangan=meta.name if meta.is_file() else None,
                )
            )
        elif nama.endswith(".meta.json"):
            hasil.append(
                BerkasKeluaran(
                    nama=nama,
                    path=path,
                    ukuran=stat.st_size,
                    diubah=datetime.fromtimestamp(stat.st_mtime),
                    jenis="metadata",
                    nama_pasangan=(
                        nama[: -len(".meta.json")]
                        if nama[: -len(".meta.json")].endswith(".enc")
                        else None
                    ),
                )
            )
        else:
            hasil.append(
                BerkasKeluaran(
                    nama=nama,
                    path=path,
                    ukuran=stat.st_size,
                    diubah=datetime.fromtimestamp(stat.st_mtime),
                    jenis="hasil",
                )
            )

    hasil.sort(key=lambda item: item.diubah, reverse=True)
    return hasil


def ringkas_keluaran(berkas: list[BerkasKeluaran]) -> dict:
    """Ringkasan isi folder keluaran untuk kartu dashboard."""
    terenkripsi = [item for item in berkas if item.jenis == "terenkripsi"]
    metadata_ = [item for item in berkas if item.jenis == "metadata"]
    return {
        "jumlah_berkas": len(berkas),
        "jumlah_terenkripsi": len(terenkripsi),
        "jumlah_metadata": len(metadata_),
        "total_ukuran": sum(item.ukuran for item in berkas),
        "ukuran_terenkripsi": sum(item.ukuran for item in terenkripsi),
        "tanpa_metadata": sum(1 for item in terenkripsi if not item.punya_meta),
    }


def tanggal_terakhir(entries) -> date | None:
    """Tanggal operasi terakhir, atau ``None`` bila riwayat kosong."""
    if not entries:
        return None
    return max(baris.waktu for baris in entries).date()
