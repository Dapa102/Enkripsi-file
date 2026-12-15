#!/usr/bin/env python3
"""Antarmuka baris perintah (CLI) sistem enkripsi berkas.

Contoh:
    python main.py buat-kunci --keluaran kunci.pem
    python main.py enkripsi laporan.pdf --kunci kunci.pub.pem
    python main.py dekripsi laporan.pdf.enc --kunci kunci.pem
    python main.py ekspor-publik --kunci kunci.pem
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import tempfile
from pathlib import Path

import batch_input
import crypto_engine as mesin
import key_manager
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
            print(" " * 60, end="\r")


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


def _konfirmasi(pesan: str) -> bool:
    try:
        jawab = input(pesan).strip().lower()
    except EOFError:
        return False
    return jawab in ("y", "ya", "yes")


# ---------------------------------------------------------------------------
# Perintah kunci
# ---------------------------------------------------------------------------


def cmd_buat_kunci(args) -> None:
    keluaran = Path(args.keluaran)
    publik = key_manager.path_publik(keluaran)
    if keluaran.exists() and not args.timpa:
        raise FileExistsError(
            f"File kunci privat sudah ada: {keluaran} "
            "(gunakan --timpa untuk menggantinya)"
        )
    if publik.exists() and not args.timpa:
        raise FileExistsError(
            f"File kunci publik sudah ada: {publik} "
            "(gunakan --timpa untuk menggantinya)"
        )

    print(f"Membuat pasangan kunci RSA-{args.bit} ...")
    passphrase = _minta_passphrase_baru()
    kunci = key_manager.buat_kunci(
        keluaran, passphrase, bit=args.bit, timpa=args.timpa
    )
    fingerprint = key_manager.fingerprint_sha256(kunci)

    print(f"\n✓ Pasangan kunci berhasil dibuat")
    print(f"  Kunci publik  : {publik}")
    print("    (untuk enkripsi, aman dibagikan, tanpa passphrase)")
    print(f"  Kunci privat  : {keluaran}")
    print("    (untuk dekripsi, rahasia, dilindungi passphrase, izin 0600)")
    print(f"  Algoritma     : RSA-{kunci.key_size}")
    print("  Fingerprint   : ")
    print(f"    {key_manager.format_fingerprint(fingerprint)}")
    print("\n  PENTING: simpan passphrase dan kunci privat ini.")
    print("  Tanpa keduanya, berkas terenkripsi TIDAK dapat dibuka.")


def cmd_info_kunci(args) -> None:
    if args.publik:
        kunci = key_manager.muat_kunci_publik(args.kunci)
        fingerprint = key_manager.fingerprint_sha256(kunci)
        print(f"✓ Kunci publik valid: {args.kunci}")
        print(f"  Algoritma  : RSA-{kunci.key_size}")
        print(f"  Fingerprint: {key_manager.format_fingerprint(fingerprint)}")
        print("  Passphrase : tidak diperlukan untuk enkripsi")
        return

    kunci = _muat_kunci(args.kunci)
    fingerprint = key_manager.fingerprint_sha256(kunci)
    print(f"✓ Kunci privat valid: {args.kunci}")
    print(f"  Algoritma  : RSA-{kunci.key_size}")
    print(f"  Fingerprint: {key_manager.format_fingerprint(fingerprint)}")
    print("  Kunci privat dilindungi passphrase: ya")


def cmd_ekspor_publik(args) -> None:
    kunci = _muat_kunci(args.kunci)
    tujuan = (
        Path(args.keluaran)
        if args.keluaran
        else key_manager.path_publik(args.kunci)
    )
    key_manager.simpan_kunci_publik(kunci, tujuan, timpa=args.timpa)

    fingerprint = key_manager.fingerprint_sha256(kunci)
    print(f"✓ Kunci publik dibuat: {tujuan}")
    print(f"  Algoritma  : RSA-{kunci.key_size}")
    print(f"  Fingerprint: {key_manager.format_fingerprint(fingerprint)}")


# ---------------------------------------------------------------------------
# Perintah enkripsi
# ---------------------------------------------------------------------------


def _siapkan_daftar(args):
    sumber = []
    for teks in args.berkas:
        path = Path(teks)
        if not path.is_file():
            raise FileNotFoundError(f"Berkas tidak ditemukan: {path}")
        sumber.append((path.name, path))
    return sumber


def _target_enkripsi(item, args, jumlah) -> Path:
    if args.keluaran:
        if jumlah > 1:
            raise ValueError(
                "Opsi --keluaran hanya berlaku untuk satu berkas hasil. "
                "Hapus --keluaran untuk memproses batch."
            )
        return Path(args.keluaran)
    return item.folder_keluar / f"{item.nama}.enc"


def cmd_enkripsi(args) -> None:
    kunci = key_manager.muat_kunci_publik(args.kunci)

    with tempfile.TemporaryDirectory(prefix="enkripsi-cli-") as teks_tmp:
        tmp = Path(teks_tmp)
        daftar = batch_input.siapkan_masukan(
            _siapkan_daftar(args), tmp / "kerja"
        )

        target_peta: dict[Path, Path] = {}
        konflik = []
        for item in daftar:
            target = _target_enkripsi(item, args, len(daftar))
            if item.sumber_asli and target.resolve() == item.sumber_asli.resolve():
                raise ValueError(
                    "Berkas hasil tidak boleh menimpa berkas sumber."
                )
            target_peta[item.path] = target
            if target.exists() and not args.timpa:
                konflik.append(str(target))

        if konflik:
            raise FileExistsError(
                "Berkas hasil berikut sudah ada (gunakan --timpa): "
                + ", ".join(konflik)
            )

        setuju_hapus = False
        jumlah_asli = sum(1 for item in daftar if item.sumber_asli)
        if args.hapus_asli and jumlah_asli:
            print(
                f"\nPERINGATAN: {jumlah_asli} berkas asli akan dihapus setelah "
                "diverifikasi."
            )
            print("Tanpa kunci privat + passphrase, data TIDAK dapat dipulihkan.")
            setuju_hapus = _konfirmasi(
                f"Hapus {jumlah_asli} berkas asli sekarang? [y/N]: "
            )

        berhasil = 0
        gagal = 0
        for urutan, item in enumerate(daftar, 1):
            target = target_peta[item.path]
            try:
                if target.exists():
                    target.unlink()
                meta_path = metadata.path_meta_default(target)
                chunk_size = max(1, int(args.chunk_mb * 1024 * 1024))

                progres = _ProgresTerminal(
                    f"[{urutan}/{len(daftar)}] Mengenkripsi {item.nama}"
                )
                try:
                    hasil = mesin.enkripsi_berkas(
                        item.path,
                        target,
                        kunci,
                        chunk_size=chunk_size,
                        nama_asli=item.nama,
                        path_meta=str(meta_path),
                        path_log=args.log,
                        progres=progres,
                    )
                finally:
                    progres.selesai()

                print(
                    f"[{urutan}/{len(daftar)}] ✓ {item.nama} -> {target.name} "
                    f"({metadata.format_ukuran(hasil.ukuran_bytes)}, "
                    f"{hasil.durasi_detik:.3f} detik)"
                )
                berhasil += 1

                if setuju_hapus and item.sumber_asli:
                    verifikasi = _ProgresTerminal(
                        f"[{urutan}/{len(daftar)}] Memverifikasi {item.nama}"
                    )
                    try:
                        mesin.hapus_asli_setelah_verifikasi(
                            str(item.sumber_asli),
                            str(target),
                            kunci,
                            progres=verifikasi,
                        )
                    finally:
                        verifikasi.selesai()
                    if args.log:
                        metadata.catat_log(
                            args.log,
                            "HAPUS-ASLI",
                            str(item.sumber_asli),
                            hasil.ukuran_bytes,
                        )
                    print(f"    berkas asli dihapus: {item.sumber_asli}")
            except Exception as kesalahan:  # noqa: BLE001
                gagal += 1
                print(f"✗ {item.nama}: {kesalahan}", file=sys.stderr)
                try:
                    target.unlink(missing_ok=True)
                except OSError:
                    pass

    print(
        f"\n✓ Selesai: {berhasil} berhasil"
        + (f", {gagal} gagal" if gagal else "")
        + "."
    )
    if gagal:
        raise KesalahanSistemEnkripsi(f"{gagal} berkas gagal diproses.")


# ---------------------------------------------------------------------------
# Perintah dekripsi
# ---------------------------------------------------------------------------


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
    kunci = _muat_kunci(args.kunci)

    with tempfile.TemporaryDirectory(prefix="dekripsi-cli-") as teks_tmp:
        tmp = Path(teks_tmp)
        daftar = batch_input.siapkan_masukan(
            _siapkan_daftar(args),
            tmp / "kerja",
            batas_item=mesin.BATAS_UKURAN_BYTES + batch_input.OVERHEAD_ENC_BYTES,
            batas_total_zip=mesin.BATAS_UKURAN_BYTES
            + batch_input.OVERHEAD_ENC_BYTES,
        )

        info_peta: dict[Path, dict] = {}
        for item in daftar:
            info = mesin.baca_info_berkas(item.path)
            if info["ukuran"] > mesin.BATAS_UKURAN_BYTES:
                raise UkuranTerlaluBesar(
                    f"`{item.nama}` berisi data "
                    f"{metadata.format_ukuran_detail(info['ukuran'])} yang "
                    "melebihi batas 20 MB."
                )
            info_peta[item.path] = info

        if args.keluaran and len(daftar) > 1:
            raise ValueError(
                "Opsi --keluaran hanya berlaku untuk satu berkas hasil. "
                "Hapus --keluaran untuk memproses batch."
            )

        target_peta: dict[Path, Path] = {}
        dipakai_per_folder: dict[Path, set[str]] = {}
        konflik = []
        for item in daftar:
            info = info_peta[item.path]
            if args.keluaran:
                target = _tujuan_dekripsi(
                    item.sumber_asli or item.path, args.keluaran, info["nama"]
                )
            else:
                dipakai = dipakai_per_folder.setdefault(
                    item.folder_keluar, set()
                )
                nama = batch_input.nama_unik(
                    batch_input.nama_aman(info["nama"], "hasil"), dipakai
                )
                target = item.folder_keluar / nama

            if item.sumber_asli and target.resolve() == item.sumber_asli.resolve():
                raise ValueError(
                    "Berkas hasil tidak boleh menimpa berkas .enc sumber."
                )
            target_peta[item.path] = target
            if target.exists() and not args.timpa:
                konflik.append(str(target))

        if konflik:
            raise FileExistsError(
                "Berkas hasil berikut sudah ada (gunakan --timpa): "
                + ", ".join(konflik)
            )

        berhasil = 0
        gagal = 0
        for urutan, item in enumerate(daftar, 1):
            target = target_peta[item.path]
            try:
                if target.exists():
                    target.unlink()
                meta_path = metadata.path_meta_default(
                    Path(str(target) + ".enc")
                )

                progres = _ProgresTerminal(
                    f"[{urutan}/{len(daftar)}] Mendekripsi {item.nama}"
                )
                try:
                    hasil = mesin.dekripsi_berkas(
                        item.path,
                        target,
                        kunci,
                        path_meta=str(meta_path),
                        path_log=args.log,
                        progres=progres,
                    )
                finally:
                    progres.selesai()

                print(
                    f"[{urutan}/{len(daftar)}] ✓ {item.nama} -> {target.name} "
                    f"({metadata.format_ukuran(hasil.ukuran_bytes)}, "
                    f"{hasil.durasi_detik:.3f} detik, SHA-256 cocok)"
                )
                berhasil += 1
            except Exception as kesalahan:  # noqa: BLE001
                gagal += 1
                print(f"✗ {item.nama}: {kesalahan}", file=sys.stderr)
                try:
                    target.unlink(missing_ok=True)
                except OSError:
                    pass

    print(
        f"\n✓ Selesai: {berhasil} berhasil"
        + (f", {gagal} gagal" if gagal else "")
        + "."
    )
    if gagal:
        raise KesalahanSistemEnkripsi(f"{gagal} berkas gagal diproses.")


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def _buat_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            "Sistem enkripsi berkas: AES-256-GCM + RSA-OAEP, kunci publik "
            "untuk enkripsi, kunci privat berpassphrase untuk dekripsi."
        ),
    )
    sub = parser.add_subparsers(dest="perintah", required=True, metavar="perintah")

    p = sub.add_parser("buat-kunci", help="Buat pasangan kunci publik + privat")
    p.add_argument(
        "--keluaran",
        default="kunci.pem",
        help="lokasi kunci privat (default: kunci.pem; publik: <nama>.pub.pem)",
    )
    p.add_argument(
        "--bit",
        type=int,
        choices=key_manager.BIT_DIDUKUNG,
        default=key_manager.BIT_DEFAULT,
        help="panjang kunci RSA (default: 3072)",
    )
    p.add_argument(
        "--timpa", action="store_true", help="timpa pasangan kunci bila sudah ada"
    )
    p.set_defaults(fungsi=cmd_buat_kunci)

    p = sub.add_parser("info-kunci", help="Tampilkan informasi & fingerprint kunci")
    p.add_argument("--kunci", default="kunci.pem", help="lokasi file kunci")
    p.add_argument(
        "--publik",
        action="store_true",
        help="periksa kunci publik (tanpa passphrase)",
    )
    p.set_defaults(fungsi=cmd_info_kunci)

    p = sub.add_parser(
        "ekspor-publik",
        help="Turunkan kunci publik dari kunci privat lama",
    )
    p.add_argument("--kunci", default="kunci.pem", help="lokasi kunci privat")
    p.add_argument(
        "--keluaran",
        help="lokasi kunci publik (default: <nama>.pub.pem)",
    )
    p.add_argument(
        "--timpa", action="store_true", help="timpa kunci publik bila sudah ada"
    )
    p.set_defaults(fungsi=cmd_ekspor_publik)

    p = sub.add_parser("enkripsi", help="Enkripsi satu atau banyak berkas / ZIP")
    p.add_argument(
        "berkas",
        nargs="+",
        help="berkas yang akan dienkripsi (bisa banyak atau .zip)",
    )
    p.add_argument(
        "--kunci",
        default="kunci.pub.pem",
        help="lokasi kunci publik (default: kunci.pub.pem)",
    )
    p.add_argument(
        "--keluaran",
        help="nama berkas .enc hasil (hanya untuk satu berkas)",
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
        "--log",
        default=metadata.LOG_DEFAULT,
        help="lokasi file log (default: riwayat.log)",
    )
    p.set_defaults(fungsi=cmd_enkripsi)

    p = sub.add_parser(
        "dekripsi", help="Dekripsi satu atau banyak berkas .enc / ZIP"
    )
    p.add_argument(
        "berkas",
        nargs="+",
        help="berkas .enc yang akan didekripsi (bisa banyak atau .zip)",
    )
    p.add_argument(
        "--kunci",
        default="kunci.pem",
        help="lokasi kunci privat (default: kunci.pem)",
    )
    p.add_argument(
        "--keluaran",
        help=(
            "folder (diakhiri '/') atau nama berkas hasil; hanya untuk satu "
            "berkas. Default: folder yang sama dengan nama asli"
        ),
    )
    p.add_argument("--timpa", action="store_true", help="timpa berkas hasil")
    p.add_argument(
        "--log",
        default=metadata.LOG_DEFAULT,
        help="lokasi file log (default: riwayat.log)",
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
