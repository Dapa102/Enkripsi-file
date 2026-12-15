#!/usr/bin/env python3
"""Antarmuka web (Streamlit) untuk sistem enkripsi berkas.

Jalankan dengan::

    streamlit run app.py
"""

from __future__ import annotations

import mimetypes
import tempfile
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

import crypto_engine as mesin
import key_manager
import laporan
import metadata
from errors import KesalahanSistemEnkripsi

BASE_DIR = Path(__file__).resolve().parent
FOLDER_KELUARAN = BASE_DIR / "keluaran"
LOG = BASE_DIR / metadata.LOG_DEFAULT
JUDUL = "Sistem Enkripsi Berkas"

st.set_page_config(
    page_title=JUDUL,
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ---------------------------------------------------------------------------
# Pembantu
# ---------------------------------------------------------------------------


def _bersihkan_state_tertunda() -> None:
    """Hapus passphrase/berkas yang tidak boleh bertahan setelah operasi."""
    for kunci in st.session_state.pop("_bersihkan", []):
        st.session_state.pop(kunci, None)


def _nama_aman(nama: str, bawaan: str = "berkas") -> str:
    """Ambil nama berkas saja, tanpa folder, dan tolak nama kosong."""
    bersih = Path(str(nama).replace("\x00", "").replace("\\", "/")).name.strip()
    if not bersih or bersih in (".", ".."):
        return bawaan
    return bersih


def _nama_kunci(nama: str) -> str:
    hasil = _nama_aman(nama, "kunci.pem")
    if not hasil.lower().endswith(".pem"):
        hasil += ".pem"
    return hasil


def _pastikan_folder() -> None:
    FOLDER_KELUARAN.mkdir(parents=True, exist_ok=True)


def _tulis_upload(upload, folder, nama: str | None = None) -> Path:
    tujuan = Path(folder) / _nama_aman(nama or upload.name)
    tujuan.write_bytes(upload.getvalue())
    return tujuan


def _tampilkan_kesalahan(kesalahan: Exception) -> None:
    if isinstance(kesalahan, (KesalahanSistemEnkripsi, FileExistsError)):
        st.error(str(kesalahan))
    elif isinstance(kesalahan, OSError):
        st.error(f"Kesalahan berkas: {kesalahan}")
    else:
        st.error(f"{type(kesalahan).__name__}: {kesalahan}")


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


def _pratinjau_laporan(path) -> None:
    if not path:
        return
    berkas = Path(path)
    if not berkas.is_file():
        return
    dokumen = berkas.read_text(encoding="utf-8")
    with st.expander("Pratinjau laporan HTML"):
        if hasattr(st, "iframe"):
            # Streamlit baru: komponen html digantikan st.iframe.
            st.iframe(dokumen, height=560)
        else:  # Streamlit 1.31-1.6x
            components.html(dokumen, height=560, scrolling=True)


def _info_berkas_upload(upload) -> dict | None:
    """Baca header .enc dari berkas unggahan tanpa membutuhkan kunci."""
    try:
        with tempfile.TemporaryDirectory(prefix="info-enc-") as tmp:
            path = _tulis_upload(upload, tmp, _nama_aman(upload.name, "berkas.enc"))
            return mesin.baca_info_berkas(path)
    except KesalahanSistemEnkripsi as kesalahan:
        st.error(str(kesalahan))
    except OSError as kesalahan:
        st.error(f"Berkas tidak dapat dibaca: {kesalahan}")
    return None


# ---------------------------------------------------------------------------
# Tab Kunci
# ---------------------------------------------------------------------------


def _tab_kunci() -> None:
    st.subheader("Buat kunci RSA")
    st.caption(
        "Kunci privat disimpan sebagai file `.pem` yang dilindungi passphrase. "
        "Simpan file kunci dan passphrase di tempat aman."
    )

    nama = st.text_input(
        "Nama file kunci",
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
        "Passphrase",
        type="password",
        key="kunci_pass1",
        help=f"Minimal {key_manager.PANJANG_MIN_PASSPHRASE} karakter.",
    )
    ulangi = st.text_input("Ulangi passphrase", type="password", key="kunci_pass2")
    timpa = st.checkbox(
        "Timpa file kunci jika sudah ada",
        key="kunci_timpa",
        help="Berkas yang sudah terenkripsi dengan kunci lama tidak dapat dibuka lagi.",
    )

    if st.button("Buat Kunci Baru", key="btn_buat_kunci", type="primary"):
        _buat_kunci(nama, bit, passphrase, ulangi, timpa)

    _render_hasil_kunci()


def _buat_kunci(nama: str, bit: int, passphrase: str, ulangi: str, timpa: bool) -> None:
    path = FOLDER_KELUARAN / _nama_kunci(nama)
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
            f"File kunci sudah ada: `{path}`. "
            "Centang 'Timpa file kunci jika sudah ada' bila memang ingin menggantinya."
        )
        return

    _pastikan_folder()
    try:
        with st.spinner(f"Membuat kunci RSA-{bit} ... (bisa beberapa detik)"):
            kunci = key_manager.buat_kunci(
                path, passphrase, bit=int(bit), timpa=bool(timpa)
            )
            fingerprint = key_manager.fingerprint_sha256(kunci)
            pem = path.read_bytes()
    except Exception as kesalahan:  # noqa: BLE001 - tampilkan pesan yang aman
        _tampilkan_kesalahan(kesalahan)
        return

    _simpan_hasil(
        "hasil_kunci",
        {
            "path": str(path),
            "nama": path.name,
            "bit": kunci.key_size,
            "fingerprint": fingerprint,
            "pem": pem,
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
        st.success("Kunci berhasil dibuat.")
        kiri, kanan = st.columns([1, 2])
        kiri.metric("Algoritma", f"RSA-{data['bit']}")
        kanan.write(f"**Lokasi:** `{data['path']}`")
        st.write("**Fingerprint SHA-256 kunci publik**")
        st.code(key_manager.format_fingerprint(data["fingerprint"]))
        st.download_button(
            "Unduh kunci .pem",
            data=data["pem"],
            file_name=data["nama"],
            mime="application/x-pem-file",
            key="dl_kunci",
            use_container_width=True,
        )
        st.warning(
            "Simpan file kunci dan passphrase di tempat aman. "
            "Tanpa keduanya, berkas terenkripsi tidak dapat dibuka."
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
        "Berkas diunggah melalui browser, lalu dienkripsi di komputer ini. "
        "Hasilnya disimpan di folder `keluaran` dan dapat diunduh kembali."
    )

    berkas = st.file_uploader(
        "Berkas yang akan dienkripsi",
        key="enc_berkas",
        help=(
            "Maksimal "
            f"{metadata.format_ukuran_detail(mesin.BATAS_UKURAN_BYTES)}."
        ),
    )
    if berkas is not None:
        nama = _nama_aman(berkas.name)
        ukuran = len(berkas.getvalue())
        tujuan_tampil = FOLDER_KELUARAN / f"{nama}.enc"
        if ukuran > mesin.BATAS_UKURAN_BYTES:
            st.error(
                f"Ukuran berkas {metadata.format_ukuran_detail(ukuran)} melebihi "
                f"batas {metadata.format_ukuran_detail(mesin.BATAS_UKURAN_BYTES)}."
            )
        else:
            st.caption(
                f"Ukuran: {metadata.format_ukuran_detail(ukuran)} · "
                f"Hasil: `{tujuan_tampil}`"
            )
            if tujuan_tampil.exists():
                st.warning(
                    f"`{tujuan_tampil.name}` sudah ada di folder keluaran. "
                    "Centang opsi timpa bila ingin menggantinya."
                )

    kunci_file = st.file_uploader(
        "File kunci (.pem)",
        type=["pem"],
        key="enc_kunci",
        help="Unggah file kunci yang dibuat pada tab Kunci.",
    )
    passphrase = st.text_input("Passphrase kunci", type="password", key="enc_pass")
    hapus = st.checkbox(
        "Hapus berkas asli setelah verifikasi",
        key="enc_hapus",
        help=(
            "Hasil enkripsi akan didekripsi uji lebih dahulu. Karena berkas "
            "diunggah dari browser, yang dihapus adalah salinan kerja di server; "
            "berkas asli di komputer Anda tidak berubah."
        ),
    )
    timpa = st.checkbox(
        "Timpa berkas .enc jika sudah ada",
        key="enc_timpa",
    )

    if st.button("Enkripsi Berkas", key="btn_enkripsi", type="primary"):
        _enkripsi(berkas, kunci_file, passphrase, hapus, timpa)

    _render_hasil_enkripsi()


def _enkripsi(berkas, kunci_file, passphrase: str, hapus: bool, timpa: bool) -> None:
    if berkas is None:
        st.error("Pilih berkas yang akan dienkripsi.")
        return
    if kunci_file is None:
        st.error("Unggah file kunci `.pem`.")
        return
    if not passphrase:
        st.error("Passphrase kunci wajib diisi.")
        return

    nama = _nama_aman(berkas.name)
    ukuran = len(berkas.getvalue())
    if ukuran > mesin.BATAS_UKURAN_BYTES:
        st.error(
            f"Ukuran berkas {metadata.format_ukuran_detail(ukuran)} melebihi "
            f"batas {metadata.format_ukuran_detail(mesin.BATAS_UKURAN_BYTES)}."
        )
        return

    tujuan = FOLDER_KELUARAN / f"{nama}.enc"
    if tujuan.exists() and not timpa:
        st.error(
            f"Berkas hasil sudah ada: `{tujuan}`. "
            "Centang 'Timpa berkas .enc jika sudah ada' untuk menggantinya."
        )
        return

    st.session_state.pop("hasil_enkripsi", None)
    _pastikan_folder()
    data = None

    try:
        with tempfile.TemporaryDirectory(prefix="enkripsi-") as tmp:
            tmp = Path(tmp)
            sumber = _tulis_upload(berkas, tmp, nama)
            kunci_path = _tulis_upload(
                kunci_file, tmp, _nama_aman(kunci_file.name, "kunci.pem")
            )
            kunci = key_manager.muat_kunci(kunci_path, passphrase)
            fingerprint = key_manager.fingerprint_sha256(kunci)

            if tujuan.exists():
                tujuan.unlink()
            meta_path = metadata.path_meta_default(tujuan)
            laporan_path = laporan.path_laporan_default(tujuan)

            bar, lapor = _progres("Mengenkripsi")
            hasil = mesin.enkripsi_berkas(
                sumber,
                tujuan,
                kunci,
                path_meta=str(meta_path),
                path_log=str(LOG),
                path_laporan=str(laporan_path),
                progres=lapor,
            )
            bar.progress(1.0, text="Enkripsi selesai.")

            diverifikasi = False
            if hapus:
                bar_verifikasi, lapor_verifikasi = _progres("Memverifikasi hasil")
                mesin.hapus_asli_setelah_verifikasi(
                    str(sumber),
                    str(tujuan),
                    kunci,
                    progres=lapor_verifikasi,
                )
                bar_verifikasi.progress(1.0, text="Verifikasi selesai.")
                metadata.catat_log(
                    LOG,
                    "HAPUS-ASLI",
                    f"{nama} (salinan server)",
                    hasil.ukuran_bytes,
                )
                diverifikasi = True

            data = {
                "path_enc": str(tujuan),
                "path_meta": hasil.path_meta,
                "path_laporan": hasil.path_laporan,
                "ukuran": hasil.ukuran_bytes,
                "durasi": hasil.durasi_detik,
                "throughput": hasil.throughput_mbps,
                "sha256": hasil.sha256,
                "bit": hasil.bit_kunci,
                "fingerprint": fingerprint,
                "hapus": diverifikasi,
            }
    except Exception as kesalahan:  # noqa: BLE001 - tampilkan pesan yang aman
        _tampilkan_kesalahan(kesalahan)
        return

    if data is not None:
        _simpan_hasil(
            "hasil_enkripsi",
            data,
            ["enc_berkas", "enc_kunci", "enc_pass", "enc_hapus", "enc_timpa"],
        )


def _render_hasil_enkripsi() -> None:
    data = st.session_state.get("hasil_enkripsi")
    if not data:
        return

    st.divider()
    st.subheader("Hasil enkripsi")
    with st.container(border=True):
        st.success("Enkripsi selesai. Berkas `.enc` siap diunduh.")
        kiri, tengah, kanan = st.columns(3)
        kiri.metric("Durasi", f"{data['durasi']:.3f} detik")
        tengah.metric("Throughput", f"{data['throughput']:.2f} MB/s")
        kanan.metric("Ukuran asli", metadata.format_ukuran(data["ukuran"]))

        st.write(f"**Berkas terenkripsi:** `{data['path_enc']}`")
        if data.get("path_meta"):
            st.write(f"**Metadata:** `{data['path_meta']}`")
        if data.get("path_laporan"):
            st.write(f"**Laporan:** `{data['path_laporan']}`")

        st.write("**SHA-256 isi asli**")
        st.code(data["sha256"])
        st.write(
            f"**Fingerprint kunci:** "
            f"`{key_manager.format_fingerprint(data['fingerprint'])}`"
        )

        unduh1, unduh2, unduh3 = st.columns(3)
        with unduh1:
            _tombol_unduh(
                data["path_enc"],
                "Unduh berkas .enc",
                "dl_enc",
                "application/octet-stream",
            )
        with unduh2:
            _tombol_unduh(
                data.get("path_meta"),
                "Unduh metadata",
                "dl_enc_meta",
                "application/json",
            )
        with unduh3:
            _tombol_unduh(
                data.get("path_laporan"),
                "Unduh laporan HTML",
                "dl_enc_laporan",
                "text/html",
            )

        if data.get("hapus"):
            st.info(
                "Salinan kerja berkas asli di server telah dihapus setelah "
                "hasil enkripsi diverifikasi. Berkas asli di komputer Anda "
                "tetap ada."
            )

        if data.get("path_meta"):
            with st.expander("Metadata JSON"):
                st.json(metadata.baca_json(data["path_meta"]))

        _pratinjau_laporan(data.get("path_laporan"))

        if st.button("Tutup hasil", key="tutup_hasil_enkripsi"):
            st.session_state.pop("hasil_enkripsi", None)
            st.rerun()


# ---------------------------------------------------------------------------
# Tab Dekripsi
# ---------------------------------------------------------------------------


def _tab_dekripsi() -> None:
    st.subheader("Dekripsi berkas")
    st.caption(
        "Unggah berkas `.enc` dan file kunci aslinya. Hasil dekripsi disimpan "
        "di folder `keluaran` dan dapat diunduh kembali."
    )

    berkas = st.file_uploader(
        "Berkas .enc",
        type=["enc"],
        key="dec_berkas",
        help="Berkas hasil enkripsi dari sistem ini.",
    )
    info = None
    if berkas is not None:
        info = _info_berkas_upload(berkas)
        if info is not None:
            nama_asli = _nama_aman(info["nama"], "hasil")
            tujuan_tampil = FOLDER_KELUARAN / nama_asli
            kiri, kanan = st.columns(2)
            kiri.metric("Ukuran asli", metadata.format_ukuran(info["ukuran"]))
            kanan.metric("Algoritma kunci", f"RSA-{info['bit']}-OAEP-SHA256")
            st.caption(
                f"Nama asli: `{nama_asli}` · Hasil: `{tujuan_tampil}`"
            )
            if tujuan_tampil.exists():
                st.warning(
                    f"`{tujuan_tampil.name}` sudah ada di folder keluaran. "
                    "Centang opsi timpa bila ingin menggantinya."
                )

    kunci_file = st.file_uploader(
        "File kunci (.pem)",
        type=["pem"],
        key="dec_kunci",
        help="Gunakan file kunci yang sama seperti saat enkripsi.",
    )
    passphrase = st.text_input("Passphrase kunci", type="password", key="dec_pass")
    timpa = st.checkbox(
        "Timpa berkas hasil jika sudah ada",
        key="dec_timpa",
    )

    if st.button("Dekripsi Berkas", key="btn_dekripsi", type="primary"):
        _dekripsi(berkas, kunci_file, passphrase, timpa, info)

    _render_hasil_dekripsi()


def _dekripsi(berkas, kunci_file, passphrase: str, timpa: bool, info: dict | None) -> None:
    if berkas is None:
        st.error("Pilih berkas `.enc` yang akan didekripsi.")
        return
    if info is None:
        # Pesan spesifik sudah ditampilkan saat header gagal dibaca.
        return
    if kunci_file is None:
        st.error("Unggah file kunci `.pem`.")
        return
    if not passphrase:
        st.error("Passphrase kunci wajib diisi.")
        return

    nama = _nama_aman(info["nama"], "hasil")
    tujuan = FOLDER_KELUARAN / nama
    if tujuan.exists() and not timpa:
        st.error(
            f"Berkas hasil sudah ada: `{tujuan}`. "
            "Centang 'Timpa berkas hasil jika sudah ada' untuk menggantinya."
        )
        return

    st.session_state.pop("hasil_dekripsi", None)
    _pastikan_folder()
    data = None

    try:
        with tempfile.TemporaryDirectory(prefix="dekripsi-") as tmp:
            tmp = Path(tmp)
            sumber = _tulis_upload(
                berkas, tmp, _nama_aman(berkas.name, "berkas.enc")
            )
            kunci_path = _tulis_upload(
                kunci_file, tmp, _nama_aman(kunci_file.name, "kunci.pem")
            )
            kunci = key_manager.muat_kunci(kunci_path, passphrase)
            fingerprint = key_manager.fingerprint_sha256(kunci)

            if tujuan.exists():
                tujuan.unlink()
            meta_path = metadata.path_meta_default(
                FOLDER_KELUARAN / _nama_aman(berkas.name, "berkas.enc")
            )

            bar, lapor = _progres("Mendekripsi")
            hasil = mesin.dekripsi_berkas(
                sumber,
                tujuan,
                kunci,
                path_meta=str(meta_path),
                path_log=str(LOG),
                progres=lapor,
            )
            bar.progress(1.0, text="Dekripsi selesai.")

            data = {
                "path_keluar": str(tujuan),
                "path_meta": hasil.path_meta,
                "ukuran": hasil.ukuran_bytes,
                "durasi": hasil.durasi_detik,
                "throughput": hasil.throughput_mbps,
                "sha256": hasil.sha256,
                "bit": hasil.bit_kunci,
                "durasi_enkripsi": hasil.durasi_enkripsi_detik,
                "fingerprint": fingerprint,
            }
    except Exception as kesalahan:  # noqa: BLE001 - tampilkan pesan yang aman
        _tampilkan_kesalahan(kesalahan)
        return

    if data is not None:
        _simpan_hasil(
            "hasil_dekripsi",
            data,
            ["dec_berkas", "dec_kunci", "dec_pass", "dec_timpa"],
        )


def _render_hasil_dekripsi() -> None:
    data = st.session_state.get("hasil_dekripsi")
    if not data:
        return

    st.divider()
    st.subheader("Hasil dekripsi")
    with st.container(border=True):
        st.success("Dekripsi selesai. SHA-256 hasil cocok dengan header berkas.")

        kiri, tengah, kanan = st.columns(3)
        kiri.metric("Ukuran hasil", metadata.format_ukuran(data["ukuran"]))
        tengah.metric("Durasi", f"{data['durasi']:.3f} detik")
        kanan.metric("Throughput", f"{data['throughput']:.2f} MB/s")

        if data.get("durasi_enkripsi") is not None:
            st.caption(
                f"Durasi enkripsi saat berkas dibuat: "
                f"{data['durasi_enkripsi']:.3f} detik"
            )

        st.write(f"**Berkas hasil:** `{data['path_keluar']}`")
        if data.get("path_meta"):
            st.write(f"**Metadata:** `{data['path_meta']}`")
        st.write("**SHA-256 isi hasil**")
        st.code(data["sha256"])
        st.write(
            f"**Fingerprint kunci:** "
            f"`{key_manager.format_fingerprint(data['fingerprint'])}`"
        )

        mime = (
            mimetypes.guess_type(data["path_keluar"])[0]
            or "application/octet-stream"
        )
        unduh1, unduh2 = st.columns(2)
        with unduh1:
            _tombol_unduh(
                data["path_keluar"],
                "Unduh berkas hasil",
                "dl_dec",
                mime,
            )
        with unduh2:
            _tombol_unduh(
                data.get("path_meta"),
                "Unduh metadata",
                "dl_dec_meta",
                "application/json",
            )

        if data.get("path_meta"):
            with st.expander("Metadata JSON"):
                st.json(metadata.baca_json(data["path_meta"]))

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
            "**RSA-OAEP-SHA256**. Kunci privat `.pem` dilindungi passphrase."
        )

        st.subheader("Folder hasil")
        st.code(str(FOLDER_KELUARAN))
        st.caption(
            "Semua berkas hasil disimpan di folder ini. Gunakan tombol unduh "
            "pada setiap hasil untuk menyimpannya ke komputer Anda."
        )

        st.subheader("Batas ukuran")
        st.write(metadata.format_ukuran_detail(mesin.BATAS_UKURAN_BYTES))

        st.subheader("Riwayat terakhir")
        if LOG.is_file():
            baris = LOG.read_text(encoding="utf-8").splitlines()[-12:]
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

    st.title("🔐 Sistem Enkripsi Berkas")
    st.caption(
        "AES-256-GCM + RSA-OAEP · kunci `.pem` dilindungi passphrase"
    )
    _sidebar()

    tab_kunci, tab_enkripsi, tab_dekripsi = st.tabs(
        ["🔑 Kunci", "🔒 Enkripsi", "🔓 Dekripsi"]
    )
    with tab_kunci:
        _tab_kunci()
    with tab_enkripsi:
        _tab_enkripsi()
    with tab_dekripsi:
        _tab_dekripsi()


main()
