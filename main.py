#!/usr/bin/env python3
"""Antarmuka baris perintah (CLI) sistem enkripsi berkas.

Contoh:
    python main.py buat-kunci --keluaran kunci.pem
    python main.py enkripsi laporan.pdf --kunci kunci.pem
    python main.py dekripsi laporan.pdf.enc --kunci kunci.pem
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

import crypto_engine as mesin
import key_manager
import laporan
import metadata
from errors import (
    KesalahanSistemEnkripsi,
    KunciTidakValid,
    PassphraseSalah,
    UkuranTerlaluBesar,
)


# ---------------------------------------------------------------------------
# Pembantu tampilan
# ---------------------------------------------------------------------------


class _ProgresTerminal:
    """Cetak persentase progres di terminal (hanya bila TTY)."""

    def __init__(self, label: str):
        self.label = label
        self.aktif = sys.stdout.isatty()
        self.terakhir = -10

    def __call__(self, fraksi: float) -> None:
        if not self.aktif:
            return
        persen = int(fraksi * 100)
        if persen >= self.terakhir + 10 or persen >= 100:
            self.terakhir = persen
            print(f"  {self.label}: {persen:3d}%", end="\r", flush=True)

    def selesai(self) -> None:
        if self.aktif:
            print(" " * 40, end="\r")


def _minta_passphrase_baru() -> str:
    while True:
        pertama = getpass.getpass("Passphrase baru: ")
        if len(pertama) < key_manager.PANJANG_MIN_PASSPHRASE:
            print(
                f"Passphrase minimal {key_manager.PANJANG_MIN_PASSPHRASE} karakter.",
                file=sys.stderr,
            )
            continue
        kedua = getpass.getpass("Ulangi passphrase: ")
        if pertama != kedua:
            print("Passphrase tidak sama, coba lagi.", file=sys.stderr)
            continue
        return pertama


def _muat_kunci(path: str, percobaan: int = 3):
    if not Path(path).is_file():
        raise KunciTidakValid(f"File kunci tidak ditemukan: {path}")
    for ke in range(percobaan):
        passphrase = getpass.getpass(f"Passphrase kunci ({Path(path).name}): ")
        try:
            return key_manager.muat_kunci(path, passphrase)
        except PassphraseSalah:
            sisa = percobaan - ke - 1
            pesan = "Passphrase salah."
            if sisa:
                pesan += f" Sisa percobaan: {sisa}."
            print(pesan, file=sys.stderr)
    raise PassphraseSalah("Terlalu banyak percobaan passphrase salah.")


def _pastikan_belum_ada(path: Path, timpa: bool) -> None:
    if not path.exists():
        return
    if not timpa:
        raise FileExistsError(
            f"Berkas sudah ada: {path} (gunakan --timpa untuk menggantinya)"
        )
    path.unlink()


def _angka_positif(teks: str) -> float:
    try:
        nilai = float(teks)
    except ValueError:
        raise argparse.ArgumentTypeError("harus berupa angka")
    if nilai <= 0:
        raise argparse.ArgumentTypeError("harus lebih dari 0")
    return nilai


# ---------------------------------------------------------------------------
# Perintah
# ---------------------------------------------------------------------------


def cmd_buat_kunci(args) -> None:
    keluaran = Path(args.keluaran)
    if keluaran.exists() and not args.timpa:
        raise FileExistsError(
            f"File kunci sudah ada: {keluaran} (gunakan --timpa untuk menggantinya)"
        )

    print(f"Membuat kunci RSA-{args.bit} ...")
    passphrase = _minta_passphrase_baru()
    kunci = key_manager.buat_kunci(
        keluaran, passphrase, bit=args.bit, timpa=args.timpa
    )
    fingerprint = key_manager.fingerprint_sha256(kunci)

    print(f"\n✓ Kunci berhasil dibuat: {keluaran}")
    print(f"  Algoritma  : RSA-{kunci.key_size}")
    print("  Fingerprint: ")
    print(f"    {key_manager.format_fingerprint(fingerprint)}")
    print("  Izin file  : 0600 (hanya pemilik)")
    print("\n  PENTING: simpan passphrase dan file kunci ini.")
    print("  Tanpa keduanya, berkas terenkripsi TIDAK dapat dibuka.")


def cmd_info_kunci(args) -> None:
    kunci = _muat_kunci(args.kunci)
    fingerprint = key_manager.fingerprint_sha256(kunci)
    print(f"✓ Kunci valid: {args.kunci}")
    print(f"  Algoritma  : RSA-{kunci.key_size}")
    print(f"  Fingerprint: {key_manager.format_fingerprint(fingerprint)}")
    print("  Kunci privat dilindungi passphrase: ya")


def cmd_enkripsi(args) -> None:
    sumber = Path(args.berkas)
    if not sumber.is_file():
        raise FileNotFoundError(f"Berkas sumber tidak ditemukan: {sumber}")

    ukuran = sumber.stat().st_size
    if ukuran > mesin.BATAS_UKURAN_BYTES:
        raise UkuranTerlaluBesar(
            f"Ukuran berkas {metadata.format_ukuran_detail(ukuran)} melebihi "
            f"batas {metadata.format_ukuran_detail(mesin.BATAS_UKURAN_BYTES)}."
        )

    tujuan = Path(args.keluaran) if args.keluaran else Path(str(sumber) + ".enc")
    if tujuan.resolve() == sumber.resolve():
        raise ValueError("Berkas hasil tidak boleh menimpa berkas sumber.")
    _pastikan_belum_ada(tujuan, args.timpa)

    kunci = _muat_kunci(args.kunci)
    chunk_size = max(1, int(args.chunk_mb * 1024 * 1024))
    path_meta = metadata.path_meta_default(tujuan)
    path_laporan = (
        Path(args.laporan)
        if args.laporan
        else laporan.path_laporan_default(tujuan)
    )

    progres = _ProgresTerminal("Mengenkripsi")
    try:
        hasil = mesin.enkripsi_berkas(
            sumber,
            tujuan,
            kunci,
            chunk_size=chunk_size,
            path_meta=str(path_meta),
            path_log=args.log,
            path_laporan=str(path_laporan),
            progres=progres,
        )
    finally:
        progres.selesai()

    ukuran_enc = Path(hasil.berkas_keluar).stat().st_size
    print("✓ Enkripsi selesai")
    print(
        f"  Berkas asli       : {hasil.berkas_masuk} "
        f"({metadata.format_ukuran(hasil.ukuran_bytes)})"
    )
    print(
        f"  Berkas terenkripsi: {hasil.berkas_keluar} "
        f"({metadata.format_ukuran(ukuran_enc)})"
    )
    print(f"  Algoritma         : RSA-{hasil.bit_kunci}-OAEP-SHA256 + AES-256-GCM")
    print(f"  Durasi            : {hasil.durasi_detik:.3f} detik")
    print(f"  Throughput        : {hasil.throughput_mbps:.2f} MB/s")
    print(f"  SHA-256 asli      : {hasil.sha256}")
    if hasil.path_meta:
        print(f"  Metadata          : {hasil.path_meta}")
    if hasil.path_laporan:
        print(f"  Laporan           : {hasil.path_laporan}")
    if hasil.path_log:
        print(f"  Log               : {hasil.path_log}")

    if args.hapus_asli:
        print("\nPERINGATAN: berkas asli akan dihapus setelah diverifikasi.")
        print("Tanpa file kunci + passphrase, data TIDAK dapat dipulihkan.")
        try:
            jawab = input(f"Hapus '{sumber.name}' sekarang? [y/N]: ").strip().lower()
        except EOFError:
            jawab = ""
        if jawab in ("y", "ya", "yes"):
            verifikasi = _ProgresTerminal("Memverifikasi")
            try:
                mesin.hapus_asli_setelah_verifikasi(
                    str(sumber), str(tujuan), kunci, progres=verifikasi
                )
            finally:
                verifikasi.selesai()
            if args.log:
                metadata.catat_log(
                    args.log,
                    "HAPUS-ASLI",
                    str(sumber),
                    hasil.ukuran_bytes,
                )
            print(f"✓ Berkas asli dihapus: {sumber}")
        else:
            print("Berkas asli dipertahankan.")


def _tujuan_dekripsi(sumber: Path, keluaran: str | None, nama_asli: str) -> Path:
    nama = Path(nama_asli).name or "hasil"
    if not keluaran:
        return sumber.parent / nama
    kel = Path(keluaran)
    if kel.is_dir() or keluaran.endswith(("/", os.sep)):
        kel.mkdir(parents=True, exist_ok=True)
        return kel / nama
    return kel


def cmd_dekripsi(args) -> None:
    sumber = Path(args.berkas)
    if not sumber.is_file():
        raise FileNotFoundError(f"Berkas .enc tidak ditemukan: {sumber}")

    info = mesin.baca_info_berkas(sumber)
    tujuan = _tujuan_dekripsi(sumber, args.keluaran, info["nama"])
    if tujuan.resolve() == sumber.resolve():
        raise ValueError("Berkas hasil tidak boleh menimpa berkas .enc sumber.")
    _pastikan_belum_ada(tujuan, args.timpa)

    kunci = _muat_kunci(args.kunci)
    path_meta = metadata.path_meta_default(sumber)

    progres = _ProgresTerminal("Mendekripsi")
    try:
        hasil = mesin.dekripsi_berkas(
            sumber,
            tujuan,
            kunci,
            path_meta=str(path_meta),
            path_log=args.log,
            progres=progres,
        )
    finally:
        progres.selesai()

    print("✓ Dekripsi selesai")
    print(
        f"  Berkas .enc      : {hasil.berkas_masuk} "
        f"({metadata.format_ukuran(Path(hasil.berkas_masuk).stat().st_size)})"
    )
    print(
        f"  Berkas hasil     : {hasil.berkas_keluar} "
        f"({metadata.format_ukuran(hasil.ukuran_bytes)})"
    )
    print(f"  Algoritma        : RSA-{hasil.bit_kunci}-OAEP-SHA256 + AES-256-GCM")
    print(f"  Durasi dekripsi  : {hasil.durasi_detik:.3f} detik")
    print(f"  Throughput       : {hasil.throughput_mbps:.2f} MB/s")
    if hasil.durasi_enkripsi_detik is not None:
        print(
            f"  Durasi enkripsi  : {hasil.durasi_enkripsi_detik:.3f} detik "
            "(tercatat saat enkripsi)"
        )
    print(f"  SHA-256          : {hasil.sha256} (cocok)")
    if Path(path_meta).is_file():
        print(f"  Metadata         : {path_meta}")
    if hasil.path_log:
        print(f"  Log              : {hasil.path_log}")


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def _buat_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            "Sistem enkripsi berkas: AES-256-GCM + RSA-OAEP, "
            "kunci .pem dilindungi passphrase."
        ),
    )
    sub = parser.add_subparsers(dest="perintah", required=True, metavar="perintah")

    p = sub.add_parser("buat-kunci", help="Buat file kunci .pem baru")
    p.add_argument(
        "--keluaran", default="kunci.pem", help="lokasi file kunci (default: kunci.pem)"
    )
    p.add_argument(
        "--bit",
        type=int,
        choices=key_manager.BIT_DIDUKUNG,
        default=key_manager.BIT_DEFAULT,
        help="panjang kunci RSA (default: 3072)",
    )
    p.add_argument(
        "--timpa", action="store_true", help="timpa file kunci bila sudah ada"
    )
    p.set_defaults(fungsi=cmd_buat_kunci)

    p = sub.add_parser("info-kunci", help="Tampilkan informasi & fingerprint kunci")
    p.add_argument("--kunci", default="kunci.pem", help="lokasi file kunci")
    p.set_defaults(fungsi=cmd_info_kunci)

    p = sub.add_parser("enkripsi", help="Enkripsi sebuah berkas")
    p.add_argument("berkas", help="berkas yang akan dienkripsi")
    p.add_argument("--kunci", default="kunci.pem", help="lokasi file kunci")
    p.add_argument(
        "--keluaran", help="nama berkas .enc hasil (default: <berkas>.enc)"
    )
    p.add_argument(
        "--hapus-asli",
        action="store_true",
        help="tawarkan hapus berkas asli setelah enkripsi terverifikasi",
    )
    p.add_argument("--timpa", action="store_true", help="timpa berkas hasil")
    p.add_argument(
        "--chunk-mb",
        type=_angka_positif,
        default=1.0,
        metavar="MB",
        help="ukuran chunk pemrosesan dalam MB (default: 1)",
    )
    p.add_argument(
        "--log", default=metadata.LOG_DEFAULT, help="lokasi file log (default: riwayat.log)"
    )
    p.add_argument(
        "--laporan",
        help="lokasi laporan HTML hasil enkripsi (default: <berkas>.enc.laporan.html)",
    )
    p.set_defaults(fungsi=cmd_enkripsi)

    p = sub.add_parser("dekripsi", help="Dekripsi sebuah berkas .enc")
    p.add_argument("berkas", help="berkas .enc yang akan didekripsi")
    p.add_argument("--kunci", default="kunci.pem", help="lokasi file kunci")
    p.add_argument(
        "--keluaran",
        help=(
            "folder (diakhiri '/') atau nama berkas hasil. "
            "Default: folder yang sama dengan nama asli"
        ),
    )
    p.add_argument("--timpa", action="store_true", help="timpa berkas hasil")
    p.add_argument(
        "--log", default=metadata.LOG_DEFAULT, help="lokasi file log (default: riwayat.log)"
    )
    p.set_defaults(fungsi=cmd_dekripsi)

    return parser


def main(argv=None) -> int:
    args = _buat_parser().parse_args(argv)
    try:
        args.fungsi(args)
        return 0
    except KeyboardInterrupt:
        print("\nDibatalkan.", file=sys.stderr)
        return 130
    except (KesalahanSistemEnkripsi, OSError, ValueError) as kesalahan:
        print(f"\n✗ {kesalahan}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
