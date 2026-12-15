"""Persiapan berkas masukan untuk operasi batch (banyak berkas + ZIP).

Modul ini tidak bergantung pada Streamlit sehingga dipakai bersama oleh CLI,
antarmuka web, dan pengujian. Tugasnya:

1. Menyalin setiap unggahan ke folder kerja sementara.
2. Membuka arsip ``.zip`` dan mengeluarkan berkas di dalamnya (struktur folder
   dipadatkan menjadi nama dasar).
3. Menegakkan batas ukuran: setiap berkas maksimal 20 MiB dan total isi satu
   ZIP maksimal 20 MiB (mode enkripsi).
4. Memberi akhiran otomatis ``(1)``, ``(2)``, ... bila ada nama yang bentrok.

Semua kesalahan validasi dilempar sebagai :class:`KesalahanBatch` agar
pemanggil dapat membatalkan **seluruh** batch sebelum satu berkas pun
diproses.
"""

from __future__ import annotations

import shutil
import zipfile
from dataclasses import dataclass
from pathlib import Path

import crypto_engine as mesin
import metadata
from errors import KesalahanSistemEnkripsi

# Cadangan ruang untuk header .enc (nama, kunci terbungkus, tag) saat
# memvalidasi berkas .enc pada mode dekripsi.
OVERHEAD_ENC_BYTES = 2 * 1024 * 1024
CHUNK_SALIN = 1024 * 1024


class KesalahanBatch(KesalahanSistemEnkripsi):
    """Satu berkas dalam batch tidak valid; seluruh batch harus dibatalkan."""


@dataclass
class BerkasMasukan:
    """Satu berkas siap proses di folder kerja."""

    nama: str
    path: Path
    ukuran: int
    asal: str
    folder_keluar: Path
    sumber_asli: Path | None = None


def nama_aman(nama: str, bawaan: str = "berkas") -> str:
    """Ambil nama berkas saja, tanpa folder, dan tolak nama kosong."""
    bersih = Path(str(nama).replace("\x00", "").replace("\\", "/")).name.strip()
    if not bersih or bersih in (".", ".."):
        return bawaan
    return bersih


def nama_unik(nama: str, dipakai: set[str]) -> str:
    """Kembalikan nama yang belum dipakai, dengan akhiran ``(1)`` bila perlu."""
    nama = nama_aman(nama)
    if nama not in dipakai:
        dipakai.add(nama)
        return nama

    batang = Path(nama).stem or "berkas"
    akhiran = Path(nama).suffix
    nomor = 1
    while True:
        kandidat = f"{batang} ({nomor}){akhiran}"
        if kandidat not in dipakai:
            dipakai.add(kandidat)
            return kandidat
        nomor += 1


def _berkas_zip(path: Path) -> bool:
    """True bila ``path`` berekstensi .zip dan benar-benar arsip ZIP."""
    if path.name.lower().endswith(".zip"):
        if not zipfile.is_zipfile(path):
            raise KesalahanBatch(
                f"`{path.name}` berekstensi .zip tetapi bukan arsip ZIP yang valid."
            )
        return True
    return False


def _baca_zip(
    path_zip: Path,
    nama_zip: str,
    folder_kerja: Path,
    dipakai: set[str],
    batas_total: int,
) -> list[BerkasMasukan]:
    """Ekstrak berkas dari satu ZIP dengan pengamanan zip bomb & zip slip."""
    try:
        with zipfile.ZipFile(path_zip) as arsip:
            entri = [info for info in arsip.infolist() if not info.is_dir()]
            if not entri:
                raise KesalahanBatch(
                    f"ZIP `{nama_zip}` tidak berisi berkas yang bisa diproses."
                )

            total_tertulis = 0
            for info in entri:
                if info.flag_bits & 0x1:
                    raise KesalahanBatch(
                        f"ZIP `{nama_zip}` dilindungi password. "
                        "Buka passwordnya terlebih dahulu, lalu unggah ulang."
                    )
                total_tertulis += info.file_size
                if total_tertulis > batas_total:
                    raise KesalahanBatch(
                        f"Total isi ZIP `{nama_zip}` "
                        f"({metadata.format_ukuran_detail(total_tertulis)}) "
                        f"melebihi batas {metadata.format_ukuran_detail(batas_total)}. "
                        "Seluruh batch dibatalkan."
                    )

            hasil: list[BerkasMasukan] = []
            sisa = batas_total
            for urutan, info in enumerate(entri):
                nama = nama_unik(nama_aman(info.filename), dipakai)
                tujuan = folder_kerja / f"zip-{urutan:04d}-{nama}"
                with arsip.open(info) as sumber, open(tujuan, "wb") as keluar:
                    while True:
                        blok = sumber.read(CHUNK_SALIN)
                        if not blok:
                            break
                        sisa -= len(blok)
                        if sisa < 0:
                            raise KesalahanBatch(
                                f"Total isi ZIP `{nama_zip}` melebihi batas "
                                f"{metadata.format_ukuran_detail(batas_total)}. "
                                "Seluruh batch dibatalkan."
                            )
                        keluar.write(blok)

                ukuran = tujuan.stat().st_size
                hasil.append(
                    BerkasMasukan(
                        nama=nama,
                        path=tujuan,
                        ukuran=ukuran,
                        asal=nama_zip,
                        folder_keluar=path_zip.parent,
                    )
                )
            return hasil
    except zipfile.BadZipFile:
        raise KesalahanBatch(f"ZIP `{nama_zip}` rusak atau tidak dapat dibaca.")
    except OSError as kesalahan:
        raise KesalahanBatch(f"ZIP `{nama_zip}` gagal dibaca: {kesalahan}")


def siapkan_masukan(
    daftar,
    folder_kerja,
    *,
    batas_item: int | None = None,
    batas_total_zip: int | None = None,
) -> list[BerkasMasukan]:
    """Siapkan daftar ``(nama, path)`` menjadi :class:`BerkasMasukan`.

    ``batas_item`` berlaku untuk setiap berkas (termasuk berkas ZIP itu
    sendiri), sedangkan ``batas_total_zip`` berlaku untuk jumlah isi semua
    entri di dalam satu ZIP.
    """
    folder_kerja = Path(folder_kerja)
    folder_kerja.mkdir(parents=True, exist_ok=True)

    batas_item = mesin.BATAS_UKURAN_BYTES if batas_item is None else batas_item
    batas_total_zip = (
        mesin.BATAS_UKURAN_BYTES if batas_total_zip is None else batas_total_zip
    )

    dipakai: set[str] = set()
    hasil: list[BerkasMasukan] = []

    for urutan, (nama, path_sumber) in enumerate(daftar):
        path_sumber = Path(path_sumber)
        nama = nama_aman(nama)

        if not path_sumber.is_file():
            raise KesalahanBatch(f"Berkas `{nama}` tidak ditemukan.")

        ukuran = path_sumber.stat().st_size
        if ukuran > batas_item:
            raise KesalahanBatch(
                f"`{nama}` berukuran {metadata.format_ukuran_detail(ukuran)}, "
                f"melebihi batas {metadata.format_ukuran_detail(batas_item)}. "
                "Seluruh batch dibatalkan."
            )

        if _berkas_zip(path_sumber):
            hasil.extend(
                _baca_zip(path_sumber, nama, folder_kerja, dipakai, batas_total_zip)
            )
            continue

        nama_unik_berkas = nama_unik(nama, dipakai)
        tujuan = folder_kerja / f"masuk-{urutan:04d}-{nama_unik_berkas}"
        shutil.copyfile(path_sumber, tujuan)
        hasil.append(
            BerkasMasukan(
                nama=nama_unik_berkas,
                path=tujuan,
                ukuran=ukuran,
                asal=nama,
                folder_keluar=path_sumber.parent,
                sumber_asli=path_sumber,
            )
        )

    if not hasil:
        raise KesalahanBatch("Tidak ada berkas yang bisa diproses.")
    return hasil
