#!/usr/bin/env python3
"""Antarmuka web (Streamlit) untuk sistem enkripsi berkas.

Jalankan dengan::

    streamlit run app.py
"""

from __future__ import annotations

import io
import mimetypes
import tempfile
import zipfile
from collections import defaultdict
from pathlib import Path

import streamlit as st

import batch_input
import crypto_engine as mesin
import key_manager
import metadata
import statistik
from batch_input import nama_aman
from errors import KesalahanSistemEnkripsi

BASE_DIR = Path(__file__).resolve().parent
FOLDER_KELUARAN = BASE_DIR / "keluaran"
LOG = BASE_DIR / metadata.LOG_DEFAULT
JUDUL = "Sistem Enkripsi Berkas"
BATAS_ZIP_UNDUH = 200 * 1024 * 1024  # batas aman ZIP unduhan dashboard

st.set_page_config(
    page_title=JUDUL,
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

_GAYA = """
<style>
  .stApp {
    background:
      radial-gradient(1100px 420px at 8% -8%, #ccfbf1 0%, transparent 55%),
      radial-gradient(900px 380px at 95% 0%, #dbeafe 0%, transparent 50%),
      linear-gradient(180deg, #f8fafc 0%, #eef2f7 100%);
  }
  .block-container { padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1220px; }
  .hero {
    background: linear-gradient(135deg, #0f766e 0%, #0e7490 55%, #1d4ed8 100%);
    border-radius: 20px; padding: 30px 34px; color: #ffffff;
    box-shadow: 0 18px 40px rgba(15, 23, 42, .18);
    margin-bottom: 18px;
  }
  .hero h1 { margin: 0 0 6px; font-size: 2rem; letter-spacing: -.02em; }
  .hero p { margin: 0; opacity: .9; font-size: .98rem; max-width: 780px; }
  .hero-badges { margin-top: 16px; display: flex; flex-wrap: wrap; gap: 8px; }
  .badge {
    background: rgba(255, 255, 255, .16); border: 1px solid rgba(255, 255, 255, .3);
    padding: 4px 12px; border-radius: 999px; font-size: .78rem; font-weight: 600;
    letter-spacing: .02em;
  }
  [data-testid="stMetric"] {
    background: rgba(255, 255, 255, .88); border: 1px solid #e2e8f0;
    border-radius: 16px; padding: 14px 16px;
    box-shadow: 0 8px 20px rgba(15, 23, 42, .06);
  }
  [data-testid="stMetricLabel"] { font-weight: 600; color: #475569; }
  [data-testid="stMetricValue"] { color: #0f172a; }
  .stTabs [data-baseweb="tab-list"] { gap: 6px; }
  .stTabs [data-baseweb="tab"] {
    background: rgba(255, 255, 255, .8); border: 1px solid #e2e8f0;
    border-bottom: none; border-radius: 12px 12px 0 0; padding: 8px 18px;
  }
  .stTabs [aria-selected="true"] {
    background: linear-gradient(135deg, #0f766e, #0e7490) !important;
    color: #ffffff !important; border-color: transparent;
  }
  .stButton > button[kind="primary"], .stDownloadButton > button {
    border-radius: 10px; border: 1px solid #0f766e;
  }
  .stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #0f766e, #0e7490);
    color: #ffffff; border: none; font-weight: 600;
  }
  div[data-testid="stExpander"] {
    background: rgba(255, 255, 255, .82); border-radius: 14px;
    border: 1px solid #e2e8f0;
  }
  .kartu-info {
    background: rgba(255, 255, 255, .85); border: 1px solid #e2e8f0;
    border-radius: 16px; padding: 16px 18px; margin-bottom: 10px;
  }
  footer { visibility: hidden; }
</style>
"""


# ---------------------------------------------------------------------------
# Pembantu
# ---------------------------------------------------------------------------


def _bersihkan_state_tertunda() -> None:
    """Hapus passphrase/berkas yang tidak boleh bertahan setelah operasi."""
    for kunci in st.session_state.pop("_bersihkan", []):
        st.session_state.pop(kunci, None)


def _nama_kunci(nama: str) -> str:
    hasil = nama_aman(nama, "kunci.pem")
    if not hasil.lower().endswith(".pem"):
        hasil += ".pem"
    return hasil


def _pastikan_folder() -> None:
    FOLDER_KELUARAN.mkdir(parents=True, exist_ok=True)


def _tulis_upload(upload, folder, nama: str | None = None) -> Path:
    tujuan = Path(folder) / nama_aman(nama or upload.name)
    tujuan.parent.mkdir(parents=True, exist_ok=True)
    tujuan.write_bytes(upload.getvalue())
    return tujuan


def _pesan_kesalahan(kesalahan: Exception) -> str:
    if isinstance(kesalahan, (KesalahanSistemEnkripsi, FileExistsError)):
        return str(kesalahan)
    if isinstance(kesalahan, OSError):
        return f"Kesalahan berkas: {kesalahan}"
    return f"{type(kesalahan).__name__}: {kesalahan}"


def _tampilkan_kesalahan(kesalahan: Exception) -> None:
    st.error(_pesan_kesalahan(kesalahan))


def _simpan_hasil(kunci_state: str, data: dict, bersihkan: list[str]) -> None:
    """Simpan hasil ke session state, lalu rerun dengan input dibersihkan."""
    st.session_state[kunci_state] = data
    st.session_state.setdefault("_bersihkan", []).extend(bersihkan)
    st.rerun()


def _progres(label: str):
    bar = st.progress(0.0, text=f"{label} ... 0%")

    def lapor(fraksi: float) -> None:
        persen = max(0, min(100, int(fraksi * 100)))
        bar.progress(float(fraksi), text=f"{label} ... {persen}%")

    return bar, lapor


def _tombol_unduh(path, label: str, key: str, mime: str) -> None:
    if not path:
        return
    berkas = Path(path)
    if not berkas.is_file():
        st.caption(f"Berkas tidak ditemukan: `{berkas}`")
        return
    st.download_button(
        label,
        data=berkas.read_bytes(),
        file_name=berkas.name,
        mime=mime,
        key=key,
        use_container_width=True,
    )


def _baris_tabel_unggahan(uploads, untuk_dekripsi: bool) -> tuple[list[dict], list[str]]:
    """Ringkas unggahan dan kumpulkan kesalahan validasi ukuran/ZIP."""
    batas = mesin.BATAS_UKURAN_BYTES
    if untuk_dekripsi:
        batas += batch_input.OVERHEAD_ENC_BYTES

    baris: list[dict] = []
    kesalahan: list[str] = []
    for upload in uploads:
        nama = nama_aman(upload.name)
        ukuran = len(upload.getvalue())
        keterangan = "—"

        if ukuran > batas:
            kesalahan.append(
                f"`{nama}` berukuran {metadata.format_ukuran_detail(ukuran)}, "
                f"melebihi batas {metadata.format_ukuran_detail(batas)}."
            )

        if nama.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(io.BytesIO(upload.getvalue())) as arsip:
                    entri = [info for info in arsip.infolist() if not info.is_dir()]
                    total = sum(info.file_size for info in entri)
                    if not entri:
                        kesalahan.append(f"ZIP `{nama}` tidak berisi berkas.")
                    if any(info.flag_bits & 0x1 for info in entri):
                        kesalahan.append(
                            f"ZIP `{nama}` dilindungi password dan belum didukung."
                        )
                    if total > batas:
                        kesalahan.append(
                            f"Total isi ZIP `{nama}` "
                            f"({metadata.format_ukuran_detail(total)}) melebihi "
                            f"batas {metadata.format_ukuran_detail(batas)}."
                        )
                    keterangan = (
                        f"ZIP · {len(entri)} berkas · "
                        f"{metadata.format_ukuran(total)}"
                    )
            except zipfile.BadZipFile:
                kesalahan.append(f"`{nama}` bukan arsip ZIP yang valid.")

        baris.append(
            {
                "Berkas": nama,
                "Ukuran": metadata.format_ukuran(ukuran),
                "Keterangan": keterangan,
            }
        )
    return baris, kesalahan


# ---------------------------------------------------------------------------
# Tab Dashboard
# ---------------------------------------------------------------------------


@st.cache_data(ttl=5, show_spinner=False)
def _riwayat_tercache(path: str, _mtime: float):
    return statistik.baca_riwayat(path)


def _tab_dashboard() -> None:
    st.subheader("Dashboard operasi")
    st.caption(
        "Ringkasan aktivitas enkripsi/dekripsi dari `riwayat.log` dan isi "
        "folder `keluaran`."
    )

    mtime = LOG.stat().st_mtime if LOG.is_file() else 0.0
    riwayat = _riwayat_tercache(str(LOG), mtime)
    berkas = statistik.pindai_keluaran(FOLDER_KELUARAN)

    if not riwayat and not berkas:
        st.info(
            "Belum ada data. Lakukan enkripsi atau dekripsi pertama, lalu "
            "dashboard akan terisi otomatis."
        )
        return

    tanggal = sorted({baris.waktu.date() for baris in riwayat})
    with st.container(border=True):
        kolom = st.columns([1.3, 1.5, 1.4])
        mulai = akhir = None
        if tanggal:
            rentang = kolom[0].date_input(
                "Rentang tanggal",
                value=(tanggal[0], tanggal[-1]),
                min_value=tanggal[0],
                max_value=tanggal[-1],
            )
            if isinstance(rentang, (tuple, list)) and len(rentang) == 2:
                mulai, akhir = rentang
        else:
            kolom[0].date_input("Rentang tanggal", disabled=True)

        opsi_aksi = sorted({baris.aksi for baris in riwayat})
        aksi = kolom[1].multiselect(
            "Jenis aksi", options=opsi_aksi, default=opsi_aksi
        )
        cari = kolom[2].text_input(
            "Cari nama berkas", placeholder="mis. laporan"
        )

    terpilih = statistik.saring_riwayat(
        riwayat, mulai=mulai, sampai=akhir, aksi=aksi or None, cari=cari
    )
    ringkas = statistik.ringkas_riwayat(terpilih)
    ringkas_folder = statistik.ringkas_keluaran(berkas)

    throughput = ringkas["throughput_rata_rata"]
    rata_throughput = (
        sum(throughput.values()) / len(throughput) if throughput else 0.0
    )

    baris1 = st.columns(4)
    baris1[0].metric("Total operasi", ringkas["total_operasi"])
    baris1[1].metric(
        "Enkripsi", ringkas["per_aksi"].get(statistik.AKSI_ENKRIPSI, 0)
    )
    baris1[2].metric(
        "Dekripsi", ringkas["per_aksi"].get(statistik.AKSI_DEKRIPSI, 0)
    )
    baris1[3].metric("Rata-rata throughput", f"{rata_throughput:.2f} MB/s")

    baris2 = st.columns(4)
    baris2[0].metric(
        "Data dienkripsi",
        metadata.format_ukuran(
            ringkas["byte_aksi"].get(statistik.AKSI_ENKRIPSI, 0)
        ),
    )
    baris2[1].metric(
        "Data didekripsi",
        metadata.format_ukuran(
            ringkas["byte_aksi"].get(statistik.AKSI_DEKRIPSI, 0)
        ),
    )
    baris2[2].metric("Berkas di keluaran", ringkas_folder["jumlah_berkas"])
    baris2[3].metric(
        "Ukuran keluaran", metadata.format_ukuran(ringkas_folder["total_ukuran"])
    )

    if ringkas_folder["tanpa_metadata"]:
        st.caption(
            f"ℹ️ {ringkas_folder['tanpa_metadata']} berkas `.enc` belum memiliki "
            "metadata pasangan."
        )

    st.markdown("#### Aktivitas harian")
    if ringkas["harian"]:
        data_harian = [
            {
                "Tanggal": hari,
                "Enkripsi": nilai.get(statistik.AKSI_ENKRIPSI, 0),
                "Dekripsi": nilai.get(statistik.AKSI_DEKRIPSI, 0),
            }
            for hari, nilai in ringkas["harian"].items()
        ]
        st.bar_chart(data_harian, x="Tanggal", y=["Enkripsi", "Dekripsi"])
    else:
        st.caption("Tidak ada data pada filter ini.")

    throughput_harian: dict[str, list[float]] = defaultdict(list)
    for baris in terpilih:
        if baris.throughput_mbps is not None:
            throughput_harian[baris.waktu.date().isoformat()].append(
                baris.throughput_mbps
            )
    if throughput_harian:
        st.markdown("#### Throughput harian (rata-rata)")
        data_throughput = [
            {"Tanggal": hari, "MB/s": sum(nilai) / len(nilai)}
            for hari, nilai in sorted(throughput_harian.items())
        ]
        st.line_chart(data_throughput, x="Tanggal", y="MB/s")

    st.markdown("#### Riwayat operasi")
    if terpilih:
        tabel = [
            {
                "Waktu": baris.waktu.strftime("%Y-%m-%d %H:%M:%S"),
                "Aksi": baris.aksi,
                "Berkas": baris.keterangan,
                "Ukuran": metadata.format_ukuran(baris.ukuran_bytes),
                "Durasi": (
                    f"{baris.durasi_detik:.3f} detik"
                    if baris.durasi_detik is not None
                    else "—"
                ),
                "Throughput": (
                    f"{baris.throughput_mbps:.2f} MB/s"
                    if baris.throughput_mbps is not None
                    else "—"
                ),
            }
            for baris in reversed(terpilih[-200:])
        ]
        st.dataframe(tabel, hide_index=True, use_container_width=True)
        if len(terpilih) > 200:
            st.caption("Menampilkan 200 operasi terbaru pada filter ini.")
    else:
        st.caption("Tidak ada riwayat pada filter ini.")

    st.markdown("#### Berkas di folder keluaran")
    if not berkas:
        st.caption("Folder keluaran masih kosong.")
        return

    jenis = st.selectbox(
        "Tampilkan",
        ["Semua", "Terenkripsi", "Metadata", "Hasil lain"],
        key="dash_jenis",
    )
    peta_jenis = {
        "Semua": None,
        "Terenkripsi": "terenkripsi",
        "Metadata": "metadata",
        "Hasil lain": "hasil",
    }
    ditampilkan = [
        item
        for item in berkas
        if peta_jenis[jenis] is None or item.jenis == peta_jenis[jenis]
    ]
    tabel_berkas = [
        {
            "Nama": item.nama,
            "Jenis": item.jenis,
            "Ukuran": metadata.format_ukuran(item.ukuran),
            "Diubah": item.diubah.strftime("%Y-%m-%d %H:%M"),
            "Metadata": "✓" if item.punya_meta else "—",
        }
        for item in ditampilkan
    ]
    st.dataframe(tabel_berkas, hide_index=True, use_container_width=True)

    with st.expander("Unduh berkas dari folder keluaran"):
        pilihan = st.multiselect(
            "Pilih berkas",
            options=[item.nama for item in ditampilkan],
            key="dash_pilih_unduh",
        )
        peta_berkas = {item.nama: item for item in ditampilkan}
        if pilihan:
            kolom_unduh = st.columns(3)
            for indeks, nama in enumerate(pilihan):
                item = peta_berkas[nama]
                with kolom_unduh[indeks % 3]:
                    st.download_button(
                        f"⬇ {nama}",
                        data=item.path.read_bytes(),
                        file_name=item.nama,
                        mime="application/octet-stream",
                        key=f"dash_dl_{indeks}",
                        use_container_width=True,
                    )

        total = sum(item.ukuran for item in berkas)
        if total > BATAS_ZIP_UNDUH:
            st.caption(
                f"Total berkas {metadata.format_ukuran(total)} melebihi batas "
                f"ZIP unduhan {metadata.format_ukuran(BATAS_ZIP_UNDUH)}. "
                "Unduh satu per satu."
            )
        else:
            if st.button("Siapkan ZIP semua berkas", key="btn_zip_keluaran"):
                buffer = io.BytesIO()
                with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as arsip:
                    for item in berkas:
                        arsip.write(item.path, arcname=item.nama)
                st.session_state["zip_keluaran"] = (
                    buffer.getvalue(),
                    f"keluaran-{metadata.waktu_sekarang()[:10]}.zip",
                )
                st.success("ZIP siap diunduh.")
            siap = st.session_state.get("zip_keluaran")
            if siap:
                st.download_button(
                    "⬇ Unduh semua (.zip)",
                    data=siap[0],
                    file_name=siap[1],
                    mime="application/zip",
                    key="dash_dl_zip",
                    use_container_width=True,
                )


# ---------------------------------------------------------------------------
# Tab Kunci
# ---------------------------------------------------------------------------


def _tab_kunci() -> None:
    st.subheader("Pasangan kunci RSA")
    st.caption(
        "Satu kali pembuatan menghasilkan **dua** berkas: kunci publik untuk "
        "enkripsi dan kunci privat untuk dekripsi."
    )

    kiri, kanan = st.columns([1.05, 1])
    with kiri:
        nama = st.text_input(
            "Nama file kunci privat",
            value="kunci.pem",
            key="kunci_nama",
            help=f"Disimpan di folder `{FOLDER_KELUARAN}`.",
        )
        bit = st.selectbox(
            "Panjang kunci RSA",
            options=list(key_manager.BIT_DIDUKUNG),
            index=list(key_manager.BIT_DIDUKUNG).index(key_manager.BIT_DEFAULT),
            format_func=lambda nilai: (
                f"RSA-{nilai} (disarankan)"
                if nilai == key_manager.BIT_DEFAULT
                else f"RSA-{nilai}"
            ),
            key="kunci_bit",
        )
        passphrase = st.text_input(
            "Passphrase kunci privat",
            type="password",
            key="kunci_pass1",
            help=f"Minimal {key_manager.PANJANG_MIN_PASSPHRASE} karakter.",
        )
        ulangi = st.text_input(
            "Ulangi passphrase", type="password", key="kunci_pass2"
        )
        timpa = st.checkbox(
            "Timpa pasangan kunci jika sudah ada",
            key="kunci_timpa",
            help="Berkas yang sudah terenkripsi dengan kunci lama tidak dapat dibuka lagi.",
        )

    with kanan:
        pratinjau_privat = FOLDER_KELUARAN / _nama_kunci(nama)
        pratinjau_publik = key_manager.path_publik(pratinjau_privat)
        st.markdown(
            f"""
<div class="kartu-info">
  <strong>🔓 Kunci publik</strong><br>
  <code>{pratinjau_publik}</code><br>
  <span style="color:#475569;font-size:.86rem">Dipakai untuk enkripsi.
  Aman dibagikan dan tidak membutuhkan passphrase.</span>
</div>
<div class="kartu-info">
  <strong>🔐 Kunci privat</strong><br>
  <code>{pratinjau_privat}</code><br>
  <span style="color:#b91c1c;font-size:.86rem">Dipakai untuk dekripsi.
  Rahasia, dilindungi passphrase, izin file 0600.</span>
</div>
""",
            unsafe_allow_html=True,
        )

    if st.button("Buat Pasangan Kunci", key="btn_buat_kunci", type="primary"):
        _buat_kunci(nama, bit, passphrase, ulangi, timpa)

    _render_hasil_kunci()


def _buat_kunci(
    nama: str, bit: int, passphrase: str, ulangi: str, timpa: bool
) -> None:
    path = FOLDER_KELUARAN / _nama_kunci(nama)
    path_pub = key_manager.path_publik(path)
    if len(passphrase) < key_manager.PANJANG_MIN_PASSPHRASE:
        st.error(
            f"Passphrase minimal {key_manager.PANJANG_MIN_PASSPHRASE} karakter."
        )
        return
    if passphrase != ulangi:
        st.error("Passphrase dan konfirmasi tidak sama.")
        return
    if path.exists() and not timpa:
        st.error(
            f"File kunci privat sudah ada: `{path}`. Centang opsi timpa bila "
            "memang ingin menggantinya."
        )
        return
    if path_pub.exists() and not timpa:
        st.error(
            f"File kunci publik sudah ada: `{path_pub}`. Centang opsi timpa "
            "bila memang ingin menggantinya."
        )
        return

    _pastikan_folder()
    try:
        with st.spinner(f"Membuat pasangan kunci RSA-{bit} ..."):
            kunci = key_manager.buat_kunci(
                path, passphrase, bit=int(bit), timpa=bool(timpa)
            )
            fingerprint = key_manager.fingerprint_sha256(kunci)
            pem_privat = path.read_bytes()
            pem_publik = path_pub.read_bytes()
    except Exception as kesalahan:  # noqa: BLE001 - tampilkan pesan yang aman
        _tampilkan_kesalahan(kesalahan)
        return

    _simpan_hasil(
        "hasil_kunci",
        {
            "path_privat": str(path),
            "path_publik": str(path_pub),
            "nama_privat": path.name,
            "nama_publik": path_pub.name,
            "bit": kunci.key_size,
            "fingerprint": fingerprint,
            "pem_privat": pem_privat,
            "pem_publik": pem_publik,
        },
        ["kunci_pass1", "kunci_pass2", "kunci_timpa"],
    )


def _render_hasil_kunci() -> None:
    data = st.session_state.get("hasil_kunci")
    if not data:
        return

    st.divider()
    st.subheader("Hasil pembuatan kunci")
    with st.container(border=True):
        st.success("Pasangan kunci berhasil dibuat.")
        kiri, tengah, kanan = st.columns(3)
        kiri.metric("Algoritma", f"RSA-{data['bit']}")
        tengah.metric("Kunci publik", data["nama_publik"])
        kanan.metric("Kunci privat", data["nama_privat"])

        st.write(f"**Kunci publik:** `{data['path_publik']}`")
        st.write(f"**Kunci privat:** `{data['path_privat']}`")
        st.write("**Fingerprint SHA-256 kunci publik**")
        st.code(key_manager.format_fingerprint(data["fingerprint"]))

        unduh1, unduh2 = st.columns(2)
        with unduh1:
            st.download_button(
                "⬇ Unduh kunci publik (.pub.pem)",
                data=data["pem_publik"],
                file_name=data["nama_publik"],
                mime="application/x-pem-file",
                key="dl_kunci_publik",
                use_container_width=True,
            )
        with unduh2:
            st.download_button(
                "⬇ Unduh kunci privat (.pem)",
                data=data["pem_privat"],
                file_name=data["nama_privat"],
                mime="application/x-pem-file",
                key="dl_kunci_privat",
                use_container_width=True,
            )

        st.warning(
            "Simpan kunci privat dan passphrase di tempat aman. Kunci publik "
            "boleh dibagikan; kunci privat tidak boleh."
        )
        if st.button("Tutup hasil", key="tutup_hasil_kunci"):
            st.session_state.pop("hasil_kunci", None)
            st.rerun()


# ---------------------------------------------------------------------------
# Tab Enkripsi
# ---------------------------------------------------------------------------


def _tab_enkripsi() -> None:
    st.subheader("Enkripsi berkas")
    st.caption(
        "Unggah banyak berkas sekaligus atau satu arsip `.zip`. Setiap berkas "
        "maksimal 20 MB; total isi ZIP juga maksimal 20 MB."
    )

    uploads = st.file_uploader(
        "Berkas yang akan dienkripsi",
        accept_multiple_files=True,
        key="enc_berkas",
        help=(
            "Bisa banyak berkas atau `.zip`. Maksimal "
            f"{metadata.format_ukuran_detail(mesin.BATAS_UKURAN_BYTES)} per berkas."
        ),
    )
    kunci_file = st.file_uploader(
        "File kunci publik (.pub.pem)",
        type=["pem"],
        key="enc_kunci",
        help=(
            "Gunakan kunci publik dari tab Kunci. Kunci privat tidak diperlukan "
            "untuk enkripsi."
        ),
    )

    baris, kesalahan = _baris_tabel_unggahan(uploads or [], untuk_dekripsi=False)
    if baris:
        st.dataframe(baris, hide_index=True, use_container_width=True)
    for pesan in kesalahan:
        st.error(pesan)

    kiri, kanan = st.columns(2)
    with kiri:
        hapus = st.checkbox(
            "Hapus salinan kerja setelah verifikasi",
            key="enc_hapus",
            help=(
                "Hasil enkripsi akan didekripsi uji lebih dahulu. Karena berkas "
                "diunggah dari browser, yang dihapus adalah salinan sementara di "
                "server; berkas asli di komputer Anda tidak berubah."
            ),
        )
    with kanan:
        timpa = st.checkbox(
            "Timpa berkas .enc jika sudah ada",
            key="enc_timpa",
        )

    siap = bool(uploads) and not kesalahan
    if st.button(
        "Enkripsi Berkas",
        key="btn_enkripsi",
        type="primary",
        disabled=not siap,
    ):
        _enkripsi(uploads, kunci_file, hapus, timpa)

    _render_hasil_enkripsi()


def _enkripsi(uploads, kunci_file, hapus: bool, timpa: bool) -> None:
    if not uploads:
        st.error("Pilih minimal satu berkas yang akan dienkripsi.")
        return
    if kunci_file is None:
        st.error("Unggah file kunci publik `.pub.pem`.")
        return

    st.session_state.pop("hasil_enkripsi", None)
    _pastikan_folder()
    items: list[dict] = []
    errors: list[str] = []
    total_ukuran = 0
    total_durasi = 0.0

    try:
        with tempfile.TemporaryDirectory(prefix="enkripsi-") as teks_tmp:
            tmp = Path(teks_tmp)
            kunci_path = _tulis_upload(
                kunci_file, tmp, nama_aman(kunci_file.name, "kunci.pub.pem")
            )
            kunci = key_manager.muat_kunci_publik(kunci_path)
            fingerprint = key_manager.fingerprint_sha256(kunci)

            sumber = []
            for indeks, upload in enumerate(uploads):
                folder = tmp / "unggahan" / f"{indeks:03d}"
                folder.mkdir(parents=True, exist_ok=True)
                path = _tulis_upload(upload, folder)
                sumber.append((upload.name, path))

            daftar = batch_input.siapkan_masukan(sumber, tmp / "kerja")

            dipakai: set[str] = set()
            target_peta: dict[Path, Path] = {}
            konflik: list[str] = []
            for item in daftar:
                nama_hasil = batch_input.nama_unik(
                    f"{item.nama}.enc", dipakai
                )
                target = FOLDER_KELUARAN / nama_hasil
                target_peta[item.path] = target
                if target.exists() and not timpa:
                    konflik.append(target.name)

            if konflik:
                st.error(
                    "Berkas hasil berikut sudah ada di folder keluaran: "
                    + ", ".join(f"`{nama}`" for nama in konflik)
                    + ". Centang 'Timpa berkas .enc jika sudah ada' atau hapus "
                    "berkas tersebut. Seluruh batch dibatalkan."
                )
                return

            for urutan, item in enumerate(daftar, 1):
                target = target_peta[item.path]
                try:
                    if target.exists():
                        target.unlink()
                    meta_path = metadata.path_meta_default(target)

                    bar, lapor = _progres(
                        f"[{urutan}/{len(daftar)}] Mengenkripsi {item.nama}"
                    )
                    hasil = mesin.enkripsi_berkas(
                        item.path,
                        target,
                        kunci,
                        nama_asli=item.nama,
                        path_meta=str(meta_path),
                        path_log=str(LOG),
                        progres=lapor,
                    )
                    bar.progress(1.0, text=f"Selesai: {item.nama}")

                    diverifikasi = False
                    if hapus:
                        bar_verifikasi, lapor_verifikasi = _progres(
                            f"[{urutan}/{len(daftar)}] Verifikasi {item.nama}"
                        )
                        mesin.hapus_asli_setelah_verifikasi(
                            str(item.path),
                            str(target),
                            kunci,
                            progres=lapor_verifikasi,
                        )
                        bar_verifikasi.progress(1.0, text="Verifikasi selesai.")
                        metadata.catat_log(
                            LOG,
                            "HAPUS-ASLI",
                            f"{item.nama} (salinan server)",
                            hasil.ukuran_bytes,
                        )
                        diverifikasi = True

                    items.append(
                        {
                            "nama": item.nama,
                            "asal": item.asal,
                            "path_enc": str(target),
                            "path_meta": hasil.path_meta,
                            "ukuran": hasil.ukuran_bytes,
                            "durasi": hasil.durasi_detik,
                            "throughput": hasil.throughput_mbps,
                            "sha256": hasil.sha256,
                            "bit": hasil.bit_kunci,
                            "fingerprint": fingerprint,
                            "hapus": diverifikasi,
                        }
                    )
                    total_ukuran += hasil.ukuran_bytes
                    total_durasi += hasil.durasi_detik
                except Exception as kesalahan:  # noqa: BLE001
                    errors.append(f"{item.nama}: {_pesan_kesalahan(kesalahan)}")
                    try:
                        target.unlink(missing_ok=True)
                    except OSError:
                        pass
    except Exception as kesalahan:  # noqa: BLE001
        _tampilkan_kesalahan(kesalahan)
        return

    if not items:
        st.error("Tidak ada berkas yang berhasil dienkripsi.")
        for pesan in errors:
            st.error(pesan)
        return

    _simpan_hasil(
        "hasil_enkripsi",
        {
            "items": items,
            "errors": errors,
            "total_ukuran": total_ukuran,
            "total_durasi": total_durasi,
            "waktu": metadata.waktu_sekarang(),
        },
        ["enc_berkas", "enc_kunci", "enc_hapus", "enc_timpa"],
    )


def _render_hasil_enkripsi() -> None:
    data = st.session_state.get("hasil_enkripsi")
    if not data:
        return

    st.divider()
    st.subheader("Hasil enkripsi")
    for pesan in data.get("errors", []):
        st.error(pesan)

    items = data.get("items", [])
    if not items:
        st.info("Tidak ada berkas yang berhasil diproses.")
        if st.button("Tutup hasil", key="tutup_hasil_enkripsi"):
            st.session_state.pop("hasil_enkripsi", None)
            st.rerun()
        return

    with st.container(border=True):
        st.success(f"{len(items)} berkas berhasil dienkripsi.")
        kiri, tengah, kanan = st.columns(3)
        kiri.metric("Berkas", len(items))
        tengah.metric(
            "Total ukuran", metadata.format_ukuran(data["total_ukuran"])
        )
        kanan.metric("Total durasi", f"{data['total_durasi']:.3f} detik")

    for indeks, item in enumerate(items):
        judul = (
            f"🔒 {item['nama']} · {metadata.format_ukuran(item['ukuran'])}"
        )
        with st.expander(judul, expanded=len(items) == 1):
            kiri, tengah, kanan = st.columns(3)
            kiri.metric("Durasi", f"{item['durasi']:.3f} detik")
            tengah.metric("Throughput", f"{item['throughput']:.2f} MB/s")
            kanan.metric("Ukuran asli", metadata.format_ukuran(item["ukuran"]))

            st.write(f"**Berkas terenkripsi:** `{item['path_enc']}`")
            if item.get("path_meta"):
                st.write(f"**Metadata:** `{item['path_meta']}`")
            st.write("**SHA-256 isi asli**")
            st.code(item["sha256"])
            st.caption(
                "Fingerprint kunci: "
                f"`{key_manager.format_fingerprint(item['fingerprint'])}`"
            )

            unduh1, unduh2 = st.columns(2)
            with unduh1:
                _tombol_unduh(
                    item["path_enc"],
                    "⬇ Unduh berkas .enc",
                    f"dl_enc_{indeks}",
                    "application/octet-stream",
                )
            with unduh2:
                _tombol_unduh(
                    item.get("path_meta"),
                    "⬇ Unduh metadata",
                    f"dl_enc_meta_{indeks}",
                    "application/json",
                )

            if item.get("hapus"):
                st.info(
                    "Salinan kerja berkas asli di server telah dihapus setelah "
                    "hasil enkripsi diverifikasi."
                )

    if st.button("Tutup hasil", key="tutup_hasil_enkripsi"):
        st.session_state.pop("hasil_enkripsi", None)
        st.rerun()


# ---------------------------------------------------------------------------
# Tab Dekripsi
# ---------------------------------------------------------------------------


def _tab_dekripsi() -> None:
    st.subheader("Dekripsi berkas")
    st.caption(
        "Unggah satu atau banyak berkas `.enc` (atau ZIP berisi `.enc`), lalu "
        "gunakan kunci privat yang sesuai."
    )

    uploads = st.file_uploader(
        "Berkas .enc atau .zip",
        type=["enc", "zip"],
        accept_multiple_files=True,
        key="dec_berkas",
        help="Berkas hasil enkripsi dari sistem ini.",
    )
    baris, kesalahan = _baris_tabel_unggahan(uploads or [], untuk_dekripsi=True)
    if baris:
        st.dataframe(baris, hide_index=True, use_container_width=True)
    for pesan in kesalahan:
        st.error(pesan)

    kunci_file = st.file_uploader(
        "File kunci privat (.pem)",
        type=["pem"],
        key="dec_kunci",
        help="Gunakan kunci privat yang dibuat bersama kunci publik saat enkripsi.",
    )
    passphrase = st.text_input(
        "Passphrase kunci privat", type="password", key="dec_pass"
    )
    timpa = st.checkbox(
        "Timpa berkas hasil jika sudah ada",
        key="dec_timpa",
    )

    siap = bool(uploads) and not kesalahan
    if st.button(
        "Dekripsi Berkas",
        key="btn_dekripsi",
        type="primary",
        disabled=not siap,
    ):
        _dekripsi(uploads, kunci_file, passphrase, timpa)

    _render_hasil_dekripsi()


def _dekripsi(uploads, kunci_file, passphrase: str, timpa: bool) -> None:
    if not uploads:
        st.error("Pilih minimal satu berkas `.enc` yang akan didekripsi.")
        return
    if kunci_file is None:
        st.error("Unggah file kunci privat `.pem`.")
        return
    if not passphrase:
        st.error("Passphrase kunci privat wajib diisi.")
        return

    st.session_state.pop("hasil_dekripsi", None)
    _pastikan_folder()
    items: list[dict] = []
    errors: list[str] = []
    total_ukuran = 0
    total_durasi = 0.0

    try:
        with tempfile.TemporaryDirectory(prefix="dekripsi-") as teks_tmp:
            tmp = Path(teks_tmp)
            kunci_path = _tulis_upload(
                kunci_file, tmp, nama_aman(kunci_file.name, "kunci.pem")
            )
            kunci = key_manager.muat_kunci(kunci_path, passphrase)
            fingerprint = key_manager.fingerprint_sha256(kunci)

            sumber = []
            for indeks, upload in enumerate(uploads):
                folder = tmp / "unggahan" / f"{indeks:03d}"
                folder.mkdir(parents=True, exist_ok=True)
                path = _tulis_upload(upload, folder)
                sumber.append((upload.name, path))

            daftar = batch_input.siapkan_masukan(
                sumber,
                tmp / "kerja",
                batas_item=mesin.BATAS_UKURAN_BYTES
                + batch_input.OVERHEAD_ENC_BYTES,
                batas_total_zip=mesin.BATAS_UKURAN_BYTES
                + batch_input.OVERHEAD_ENC_BYTES,
            )

            # Pre-flight: baca semua header sebelum satu berkas pun diproses.
            info_peta: dict[Path, dict] = {}
            masalah_header: list[str] = []
            for item in daftar:
                try:
                    info = mesin.baca_info_berkas(item.path)
                    if info["ukuran"] > mesin.BATAS_UKURAN_BYTES:
                        masalah_header.append(
                            f"`{item.nama}` berisi data "
                            f"{metadata.format_ukuran_detail(info['ukuran'])} "
                            "yang melebihi batas 20 MB."
                        )
                    else:
                        info_peta[item.path] = info
                except Exception as kesalahan:  # noqa: BLE001
                    masalah_header.append(
                        f"`{item.nama}`: {_pesan_kesalahan(kesalahan)}"
                    )

            if masalah_header:
                st.error(
                    "Seluruh batch dibatalkan karena ada berkas yang tidak valid:"
                )
                for pesan in masalah_header:
                    st.error(pesan)
                return

            dipakai: set[str] = set()
            target_peta: dict[Path, Path] = {}
            konflik: list[str] = []
            for item in daftar:
                info = info_peta[item.path]
                nama_hasil = batch_input.nama_unik(
                    nama_aman(info["nama"], "hasil"), dipakai
                )
                target = FOLDER_KELUARAN / nama_hasil
                target_peta[item.path] = target
                if target.exists() and not timpa:
                    konflik.append(target.name)

            if konflik:
                st.error(
                    "Berkas hasil berikut sudah ada di folder keluaran: "
                    + ", ".join(f"`{nama}`" for nama in konflik)
                    + ". Centang 'Timpa berkas hasil jika sudah ada' atau hapus "
                    "berkas tersebut. Seluruh batch dibatalkan."
                )
                return

            for urutan, item in enumerate(daftar, 1):
                info = info_peta[item.path]
                target = target_peta[item.path]
                try:
                    if target.exists():
                        target.unlink()
                    meta_path = metadata.path_meta_default(
                        FOLDER_KELUARAN / f"{target.name}.enc"
                    )

                    bar, lapor = _progres(
                        f"[{urutan}/{len(daftar)}] Mendekripsi {item.nama}"
                    )
                    hasil = mesin.dekripsi_berkas(
                        item.path,
                        target,
                        kunci,
                        path_meta=str(meta_path),
                        path_log=str(LOG),
                        progres=lapor,
                    )
                    bar.progress(1.0, text=f"Selesai: {target.name}")

                    items.append(
                        {
                            "nama": target.name,
                            "asal": item.asal,
                            "path_keluar": str(target),
                            "path_meta": hasil.path_meta,
                            "ukuran": hasil.ukuran_bytes,
                            "durasi": hasil.durasi_detik,
                            "throughput": hasil.throughput_mbps,
                            "sha256": hasil.sha256,
                            "bit": hasil.bit_kunci,
                            "durasi_enkripsi": hasil.durasi_enkripsi_detik,
                            "fingerprint": fingerprint,
                        }
                    )
                    total_ukuran += hasil.ukuran_bytes
                    total_durasi += hasil.durasi_detik
                except Exception as kesalahan:  # noqa: BLE001
                    errors.append(
                        f"{item.nama}: {_pesan_kesalahan(kesalahan)}"
                    )
                    try:
                        target.unlink(missing_ok=True)
                    except OSError:
                        pass
    except Exception as kesalahan:  # noqa: BLE001
        _tampilkan_kesalahan(kesalahan)
        return

    if not items:
        st.error("Tidak ada berkas yang berhasil didekripsi.")
        for pesan in errors:
            st.error(pesan)
        return

    _simpan_hasil(
        "hasil_dekripsi",
        {
            "items": items,
            "errors": errors,
            "total_ukuran": total_ukuran,
            "total_durasi": total_durasi,
            "waktu": metadata.waktu_sekarang(),
        },
        ["dec_berkas", "dec_kunci", "dec_pass", "dec_timpa"],
    )


def _render_hasil_dekripsi() -> None:
    data = st.session_state.get("hasil_dekripsi")
    if not data:
        return

    st.divider()
    st.subheader("Hasil dekripsi")
    for pesan in data.get("errors", []):
        st.error(pesan)

    items = data.get("items", [])
    if not items:
        st.info("Tidak ada berkas yang berhasil diproses.")
        if st.button("Tutup hasil", key="tutup_hasil_dekripsi"):
            st.session_state.pop("hasil_dekripsi", None)
            st.rerun()
        return

    with st.container(border=True):
        st.success(f"{len(items)} berkas berhasil didekripsi.")
        kiri, tengah, kanan = st.columns(3)
        kiri.metric("Berkas", len(items))
        tengah.metric(
            "Total ukuran", metadata.format_ukuran(data["total_ukuran"])
        )
        kanan.metric("Total durasi", f"{data['total_durasi']:.3f} detik")

    for indeks, item in enumerate(items):
        judul = (
            f"🔓 {item['nama']} · {metadata.format_ukuran(item['ukuran'])}"
        )
        with st.expander(judul, expanded=len(items) == 1):
            kiri, tengah, kanan = st.columns(3)
            kiri.metric("Durasi", f"{item['durasi']:.3f} detik")
            tengah.metric("Throughput", f"{item['throughput']:.2f} MB/s")
            kanan.metric("Ukuran hasil", metadata.format_ukuran(item["ukuran"]))

            if item.get("durasi_enkripsi") is not None:
                st.caption(
                    "Durasi enkripsi saat berkas dibuat: "
                    f"{item['durasi_enkripsi']:.3f} detik"
                )

            st.write(f"**Berkas hasil:** `{item['path_keluar']}`")
            if item.get("path_meta"):
                st.write(f"**Metadata:** `{item['path_meta']}`")
            st.write("**SHA-256 isi hasil**")
            st.code(item["sha256"])
            st.caption(
                "Fingerprint kunci: "
                f"`{key_manager.format_fingerprint(item['fingerprint'])}`"
            )

            mime = (
                mimetypes.guess_type(item["path_keluar"])[0]
                or "application/octet-stream"
            )
            unduh1, unduh2 = st.columns(2)
            with unduh1:
                _tombol_unduh(
                    item["path_keluar"],
                    "⬇ Unduh berkas hasil",
                    f"dl_dec_{indeks}",
                    mime,
                )
            with unduh2:
                _tombol_unduh(
                    item.get("path_meta"),
                    "⬇ Unduh metadata",
                    f"dl_dec_meta_{indeks}",
                    "application/json",
                )

    if st.button("Tutup hasil", key="tutup_hasil_dekripsi"):
        st.session_state.pop("hasil_dekripsi", None)
        st.rerun()


# ---------------------------------------------------------------------------
# Kerangka halaman
# ---------------------------------------------------------------------------


def _sidebar() -> None:
    with st.sidebar:
        st.header("Informasi")
        st.write(
            "Enkripsi hibrida **AES-256-GCM** dengan kunci yang dibungkus "
            "**RSA-OAEP-SHA256**."
        )
        st.markdown(
            """
- **Kunci publik** → enkripsi
- **Kunci privat** + passphrase → dekripsi
"""
        )

        st.subheader("Folder hasil")
        st.code(str(FOLDER_KELUARAN))

        st.subheader("Batas ukuran")
        st.write(metadata.format_ukuran_detail(mesin.BATAS_UKURAN_BYTES))
        st.caption("Berlaku per berkas dan untuk total isi ZIP.")

        st.subheader("Riwayat terakhir")
        if LOG.is_file():
            baris = LOG.read_text(encoding="utf-8").splitlines()[-8:]
            st.code(
                "\n".join(baris) if baris else "(belum ada riwayat)",
                language=None,
            )
        else:
            st.caption("Belum ada riwayat operasi.")

        st.warning(
            "Aplikasi ini berjalan lokal. Jangan membukanya ke jaringan publik "
            "tanpa autentikasi dan HTTPS."
        )


def main() -> None:
    _bersihkan_state_tertunda()

    st.markdown(_GAYA, unsafe_allow_html=True)
    st.markdown(
        """
<div class="hero">
  <h1>🔐 Sistem Enkripsi Berkas</h1>
  <p>Enkripsi hibrida AES-256-GCM + RSA-OAEP dengan pemisahan kunci:
  kunci publik untuk enkripsi, kunci privat untuk dekripsi.</p>
  <div class="hero-badges">
    <span class="badge">Maks 20 MB / berkas</span>
    <span class="badge">Banyak berkas &amp; ZIP</span>
    <span class="badge">Dashboard aktivitas</span>
    <span class="badge">Kunci privat berpassphrase</span>
  </div>
</div>
""",
        unsafe_allow_html=True,
    )

    _sidebar()

    tab_dashboard, tab_kunci, tab_enkripsi, tab_dekripsi = st.tabs(
        ["📊 Dashboard", "🔑 Kunci", "🔒 Enkripsi", "🔓 Dekripsi"]
    )
    with tab_dashboard:
        _tab_dashboard()
    with tab_kunci:
        _tab_kunci()
    with tab_enkripsi:
        _tab_enkripsi()
    with tab_dekripsi:
        _tab_dekripsi()


main()
