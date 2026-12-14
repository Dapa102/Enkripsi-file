"""Utilitas penulisan metadata JSON dan log riwayat operasi."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

LOG_DEFAULT = "riwayat.log"


def waktu_sekarang() -> str:
    """Waktu lokal dalam format ISO-8601 (contoh: 2026-12-14T19:40:12+07:00)."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def format_ukuran(jumlah_byte: int) -> str:
    jumlah_byte = int(jumlah_byte)
    if jumlah_byte < 1024:
        return f"{jumlah_byte} B"
    nilai = float(jumlah_byte)
    for satuan in ("KB", "MB", "GB", "TB"):
        nilai /= 1024.0
        if nilai < 1024.0 or satuan == "TB":
            return f"{nilai:.2f} {satuan}"
    return f"{nilai:.2f} TB"


def format_ukuran_detail(jumlah_byte: int) -> str:
    """Ukuran mudah dibaca beserta jumlah byte persisnya."""
    return f"{format_ukuran(jumlah_byte)} ({int(jumlah_byte)} byte)"


def path_meta_default(berkas_enc) -> Path:
    """Lokasi metadata bawaan: ``namafile.enc.meta.json``."""
    return Path(str(berkas_enc) + ".meta.json")


def baca_json(path) -> dict:
    """Baca JSON; kembalikan dict kosong bila file tidak ada atau rusak."""
    try:
        with open(path, encoding="utf-8") as berkas:
            isi = json.load(berkas)
        return isi if isinstance(isi, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def simpan_json(path, data: dict) -> None:
    """Tulis JSON secara atomik (file sementara lalu rename)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, sementara = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name, suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as berkas:
            json.dump(data, berkas, indent=2, ensure_ascii=False)
            berkas.write("\n")
            berkas.flush()
            os.fsync(berkas.fileno())
        os.replace(sementara, path)
    finally:
        if os.path.exists(sementara):
            try:
                os.remove(sementara)
            except OSError:
                pass


def catat_log(
    path,
    aksi: str,
    keterangan: str,
    ukuran_byte: int,
    durasi_detik: float | None = None,
    throughput_mbps: float | None = None,
) -> None:
    """Tambahkan satu baris riwayat operasi. Passphrase tidak pernah dicatat."""
    if not path:
        return
    durasi = f"{durasi_detik:.3f} detik" if durasi_detik is not None else "-"
    throughput = (
        f"{throughput_mbps:.2f} MB/s" if throughput_mbps is not None else "-"
    )
    baris = " | ".join(
        [
            waktu_sekarang(),
            aksi,
            keterangan,
            format_ukuran(ukuran_byte),
            durasi,
            throughput,
        ]
    )
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as berkas:
        berkas.write(baris + "\n")
