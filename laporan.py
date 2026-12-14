"""Pembuatan laporan HTML hasil operasi enkripsi.

Laporan ditulis sebagai satu berkas HTML mandiri (tanpa aset eksternal)
sehingga dapat dibuka di peramban, dicetak, atau disimpan sebagai PDF.
Berkas ini juga yang dipakai tombol "Unduh Laporan" pada GUI.
"""

from __future__ import annotations

import html
import os
import tempfile
from pathlib import Path

import key_manager
import metadata


def path_laporan_default(berkas_keluar) -> Path:
    """Lokasi laporan bawaan: ``namafile.enc.laporan.html``."""
    return Path(str(berkas_keluar) + ".laporan.html")


def _tampilkan_atau_dash(path: str | None) -> str:
    return html.escape(str(path)) if path else "-"


def _render_html(hasil, kunci, waktu: str) -> str:
    """Susun dokumen HTML laporan dari objek ``HasilOperasi``."""
    try:
        ukuran_keluar = metadata.format_ukuran(
            Path(hasil.berkas_keluar).stat().st_size
        )
    except OSError:
        ukuran_keluar = "-"

    fingerprint = "-"
    if kunci is not None:
        fingerprint = key_manager.format_fingerprint(
            key_manager.fingerprint_sha256(kunci)
        )

    algoritma = f"AES-256-GCM + RSA-{hasil.bit_kunci}-OAEP-SHA256"
    aksi = html.escape(hasil.aksi or "-")
    judul = "Laporan Enkripsi Berkas" if hasil.aksi == "ENKRIPSI" else "Laporan Dekripsi Berkas"

    baris = [
        ("Waktu laporan", html.escape(waktu)),
        ("Aksi", aksi),
        ("Status", '<span class="lencana">BERHASIL</span>'),
        ("Berkas asli", _tampilkan_atau_dash(hasil.berkas_masuk)),
        ("Ukuran asli", metadata.format_ukuran(hasil.ukuran_bytes)),
        ("Berkas hasil", _tampilkan_atau_dash(hasil.berkas_keluar)),
        ("Ukuran hasil", ukuran_keluar),
        ("Durasi", f"{hasil.durasi_detik:.3f} detik"),
        ("Throughput", f"{hasil.throughput_mbps:.2f} MB/s"),
        ("SHA-256 isi asli", f'<span class="hash">{html.escape(hasil.sha256)}</span>'),
        ("Algoritma", html.escape(algoritma)),
        ("Fingerprint kunci", f'<span class="hash">{html.escape(fingerprint)}</span>'),
        ("Metadata", _tampilkan_atau_dash(hasil.path_meta)),
        ("Log", _tampilkan_atau_dash(hasil.path_log)),
    ]

    isi_baris = "\n".join(
        f"      <tr><th>{label}</th><td>{nilai}</td></tr>" for label, nilai in baris
    )

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{judul}</title>
  <style>
    :root {{ color-scheme: light; }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; padding: 32px 16px;
      font-family: "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif;
      background: #f3f5f9; color: #1f2937;
    }}
    .kartu {{
      max-width: 820px; margin: 0 auto; background: #ffffff;
      border: 1px solid #dbe1ea; border-radius: 14px;
      box-shadow: 0 10px 30px rgba(15, 23, 42, .08); overflow: hidden;
    }}
    header {{
      padding: 24px 28px; background: linear-gradient(135deg, #0f766e, #115e59);
      color: #ffffff;
    }}
    header h1 {{ margin: 0 0 4px; font-size: 22px; }}
    header p {{ margin: 0; opacity: .85; font-size: 13px; }}
    main {{ padding: 24px 28px 28px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ text-align: left; padding: 10px 12px; vertical-align: top; border-bottom: 1px solid #e5e9f0; }}
    th {{ width: 32%; color: #475569; font-weight: 600; white-space: nowrap; }}
    td {{ word-break: break-word; }}
    .lencana {{
      display: inline-block; padding: 2px 10px; border-radius: 999px;
      background: #dcfce7; color: #166534; font-size: 12px; font-weight: 700;
      letter-spacing: .04em;
    }}
    .hash {{ font-family: "Cascadia Mono", Consolas, monospace; font-size: 12px; }}
    .catatan {{
      margin-top: 18px; padding: 12px 14px; border-radius: 10px;
      background: #f8fafc; border: 1px solid #e2e8f0;
      color: #475158; font-size: 12.5px; line-height: 1.55;
    }}
    footer {{ padding: 0 28px 22px; color: #94a3b8; font-size: 11.5px; }}
    @media print {{
      body {{ background: #ffffff; padding: 0; }}
      .kartu {{ border: none; box-shadow: none; }}
    }}
  </style>
</head>
<body>
  <div class="kartu">
    <header>
      <h1>{judul}</h1>
      <p>Sistem Enkripsi Berkas · AES-256-GCM + RSA-OAEP</p>
    </header>
    <main>
      <table>
{isi_baris}
      </table>
      <div class="catatan">
        Laporan ini dibuat otomatis setelah operasi selesai dan diverifikasi.
        Simpan berkas laporan ini sebagai bukti hasil enkripsi. Berkas
        <strong>.enc</strong> hanya dapat dibuka kembali dengan file kunci
        <strong>.pem</strong> dan passphrase yang sama.
      </div>
    </main>
    <footer>Dibuat oleh Sistem Enkripsi Berkas pada {html.escape(waktu)}.</footer>
  </div>
</body>
</html>
"""


def buat_laporan_html(hasil, kunci, path=None) -> Path:
    """Tulis laporan HTML secara atomik dan kembalikan lokasinya."""
    tujuan = Path(path) if path else path_laporan_default(hasil.berkas_keluar)
    tujuan.parent.mkdir(parents=True, exist_ok=True)

    waktu = metadata.waktu_sekarang()
    dokumen = _render_html(hasil, kunci, waktu)

    fd, sementara = tempfile.mkstemp(
        dir=str(tujuan.parent), prefix=tujuan.name, suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as berkas:
            berkas.write(dokumen)
            berkas.flush()
            os.fsync(berkas.fileno())
        os.replace(sementara, tujuan)
    finally:
        if os.path.exists(sementara):
            try:
                os.remove(sementara)
            except OSError:
                pass

    return tujuan
