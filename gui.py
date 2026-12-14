#!/usr/bin/env python3
"""Antarmuka grafis (Tkinter) untuk sistem enkripsi berkas.

Jalankan dengan::

    python gui.py
"""

from __future__ import annotations

import queue
import shutil
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import crypto_engine as mesin
import key_manager
import laporan
import metadata
from errors import KesalahanSistemEnkripsi

JUDUL = "Sistem Enkripsi Berkas"
LOG = metadata.LOG_DEFAULT


class Aplikasi(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(JUDUL)
        self.geometry("780x640")
        self.minsize(700, 580)

        self._antrean: queue.Queue = queue.Queue()
        self._sibuk = False
        self._tombols: list[ttk.Button] = []
        self._laporan_terakhir: Path | None = None

        self._siapkan_gaya()
        self._bangun_ui()

    # ------------------------------------------------------------------
    # Tampilan
    # ------------------------------------------------------------------

    def _siapkan_gaya(self) -> None:
        gaya = ttk.Style(self)
        try:
            gaya.theme_use("clam")
        except tk.TclError:
            pass
        gaya.configure("Judul.TLabel", font=("TkDefaultFont", 17, "bold"))
        gaya.configure("Sub.TLabel", foreground="#555555")
        gaya.configure("Petunjuk.TLabel", foreground="#666666")
        gaya.configure("Aksi.TButton", padding=(14, 6))
        gaya.configure("Progress.Horizontal.TProgressbar", thickness=14)

    def _bangun_ui(self) -> None:
        kepala = ttk.Frame(self, padding=(18, 14, 18, 0))
        kepala.pack(fill="x")
        ttk.Label(kepala, text=JUDUL, style="Judul.TLabel").pack(anchor="w")
        ttk.Label(
            kepala,
            text="AES-256-GCM + RSA-OAEP · kunci .pem dilindungi passphrase",
            style="Sub.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=18, pady=14)
        notebook.add(self._tab_kunci(notebook), text="  Kunci  ")
        notebook.add(self._tab_enkripsi(notebook), text="  Enkripsi  ")
        notebook.add(self._tab_dekripsi(notebook), text="  Dekripsi  ")

        bawah = ttk.Frame(self, padding=(18, 0, 18, 16))
        bawah.pack(fill="x")
        self.progress = ttk.Progressbar(
            bawah,
            maximum=1.0,
            mode="determinate",
            style="Progress.Horizontal.TProgressbar",
        )
        self.progress.pack(fill="x")
        self.status_var = tk.StringVar(value="Siap.")
        ttk.Label(bawah, textvariable=self.status_var).pack(anchor="w", pady=(6, 0))

    def _baris_input(self, induk, baris, label, variabel, tombol=None, rahasia=False):
        ttk.Label(induk, text=label).grid(
            row=baris, column=0, sticky="w", padx=(0, 10), pady=6
        )
        entri = ttk.Entry(
            induk, textvariable=variabel, show="*" if rahasia else ""
        )
        entri.grid(row=baris, column=1, sticky="ew", pady=6)
        if tombol:
            teks, perintah = tombol
            ttk.Button(induk, text=teks, command=perintah, width=9).grid(
                row=baris, column=2, padx=(8, 0), pady=6
            )
        return entri

    def _tab_kunci(self, induk) -> ttk.Frame:
        tab = ttk.Frame(induk, padding=18)
        tab.columnconfigure(1, weight=1)

        self.var_kunci_path = tk.StringVar(value="kunci.pem")
        self.var_bit = tk.StringVar(value=str(key_manager.BIT_DEFAULT))
        self.var_pass_kunci = tk.StringVar()
        self.var_pass_kunci2 = tk.StringVar()

        self._baris_input(
            tab,
            0,
            "Lokasi file kunci",
            self.var_kunci_path,
            tombol=("Simpan...", self._pilih_lokasi_kunci),
        )
        ttk.Label(tab, text="Panjang kunci RSA").grid(
            row=1, column=0, sticky="w", padx=(0, 10), pady=6
        )
        ttk.Combobox(
            tab,
            textvariable=self.var_bit,
            values=[str(b) for b in key_manager.BIT_DIDUKUNG],
            state="readonly",
            width=10,
        ).grid(row=1, column=1, sticky="w", pady=6)
        ttk.Label(
            tab,
            text="3072-bit disarankan: aman dan tidak terlalu lambat.",
            style="Petunjuk.TLabel",
        ).grid(row=1, column=2, sticky="w", padx=(8, 0), pady=6)

        self._baris_input(
            tab, 2, "Passphrase", self.var_pass_kunci, rahasia=True
        )
        self._baris_input(
            tab, 3, "Ulangi passphrase", self.var_pass_kunci2, rahasia=True
        )
        ttk.Label(
            tab,
            text=f"Minimal {key_manager.PANJANG_MIN_PASSPHRASE} karakter. "
            "Passphrase tidak dapat dipulihkan jika lupa.",
            style="Petunjuk.TLabel",
        ).grid(row=4, column=1, sticky="w", pady=(0, 8))

        tombol = ttk.Button(
            tab,
            text="Buat Kunci Baru",
            style="Aksi.TButton",
            command=self._buat_kunci,
        )
        tombol.grid(row=5, column=0, columnspan=2, sticky="w", pady=(6, 12))
        self._tombols.append(tombol)

        ttk.Label(tab, text="Informasi kunci").grid(
            row=6, column=0, columnspan=3, sticky="w"
        )
        self.info_kunci = tk.Text(
            tab, height=8, wrap="word", state="disabled", relief="solid", borderwidth=1
        )
        self.info_kunci.grid(
            row=7, column=0, columnspan=3, sticky="nsew", pady=(4, 0)
        )
        tab.rowconfigure(7, weight=1)
        return tab

    def _tab_enkripsi(self, induk) -> ttk.Frame:
        tab = ttk.Frame(induk, padding=18)
        tab.columnconfigure(1, weight=1)

        self.var_enc_berkas = tk.StringVar()
        self.var_enc_kunci = tk.StringVar(value="kunci.pem")
        self.var_enc_pass = tk.StringVar()
        self.var_hapus = tk.BooleanVar(value=False)

        self._baris_input(
            tab,
            0,
            "Berkas yang dienkripsi",
            self.var_enc_berkas,
            tombol=("Pilih...", lambda: self._pilih_berkas(self.var_enc_berkas)),
        )
        self._baris_input(
            tab,
            1,
            "File kunci (.pem)",
            self.var_enc_kunci,
            tombol=("Pilih...", lambda: self._pilih_kunci(self.var_enc_kunci)),
        )
        self._baris_input(
            tab, 2, "Passphrase kunci", self.var_enc_pass, rahasia=True
        )

        ttk.Checkbutton(
            tab,
            text="Hapus berkas asli setelah enkripsi (diverifikasi lebih dahulu)",
            variable=self.var_hapus,
        ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(4, 2))
        ttk.Label(
            tab,
            text=(
                "Hasil: <nama berkas>.enc + .meta.json + laporan .html. "
                f"Maksimal {metadata.format_ukuran(mesin.BATAS_UKURAN_BYTES)} per berkas."
            ),
            style="Petunjuk.TLabel",
        ).grid(row=4, column=0, columnspan=3, sticky="w", pady=(0, 14))

        aksi = ttk.Frame(tab)
        aksi.grid(row=5, column=0, columnspan=3, sticky="w")
        tombol = ttk.Button(
            aksi,
            text="Enkripsi Berkas",
            style="Aksi.TButton",
            command=self._enkripsi,
        )
        tombol.pack(side="left")
        self._tombols.append(tombol)

        self.tombol_laporan = ttk.Button(
            aksi,
            text="Unduh Laporan (HTML)",
            command=self._unduh_laporan,
            state="disabled",
        )
        self.tombol_laporan.pack(side="left", padx=(8, 0))
        return tab

    def _tab_dekripsi(self, induk) -> ttk.Frame:
        tab = ttk.Frame(induk, padding=18)
        tab.columnconfigure(1, weight=1)

        self.var_dek_berkas = tk.StringVar()
        self.var_dek_kunci = tk.StringVar(value="kunci.pem")
        self.var_dek_pass = tk.StringVar()
        self.var_dek_folder = tk.StringVar()

        self._baris_input(
            tab,
            0,
            "Berkas .enc",
            self.var_dek_berkas,
            tombol=("Pilih...", lambda: self._pilih_berkas_enc(self.var_dek_berkas)),
        )
        self._baris_input(
            tab,
            1,
            "File kunci (.pem)",
            self.var_dek_kunci,
            tombol=("Pilih...", lambda: self._pilih_kunci(self.var_dek_kunci)),
        )
        self._baris_input(
            tab, 2, "Passphrase kunci", self.var_dek_pass, rahasia=True
        )
        self._baris_input(
            tab,
            3,
            "Folder hasil (opsional)",
            self.var_dek_folder,
            tombol=("Pilih...", lambda: self._pilih_folder(self.var_dek_folder)),
        )
        ttk.Label(
            tab,
            text="Kosongkan folder hasil untuk menyimpan di samping berkas .enc.",
            style="Petunjuk.TLabel",
        ).grid(row=4, column=1, sticky="w", pady=(0, 14))

        tombol = ttk.Button(
            tab,
            text="Dekripsi Berkas",
            style="Aksi.TButton",
            command=self._dekripsi,
        )
        tombol.grid(row=5, column=0, columnspan=2, sticky="w")
        self._tombols.append(tombol)
        return tab

    # ------------------------------------------------------------------
    # Dialog berkas
    # ------------------------------------------------------------------

    def _pilih_lokasi_kunci(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self,
            title="Simpan kunci",
            defaultextension=".pem",
            initialfile="kunci.pem",
            filetypes=[("Kunci PEM", "*.pem"), ("Semua berkas", "*.*")],
        )
        if path:
            self.var_kunci_path.set(path)

    def _pilih_berkas(self, variabel: tk.StringVar) -> None:
        path = filedialog.askopenfilename(parent=self, title="Pilih berkas")
        if path:
            variabel.set(path)

    def _pilih_berkas_enc(self, variabel: tk.StringVar) -> None:
        path = filedialog.askopenfilename(
            parent=self,
            title="Pilih berkas terenkripsi",
            filetypes=[("Berkas terenkripsi", "*.enc"), ("Semua berkas", "*.*")],
        )
        if path:
            variabel.set(path)

    def _pilih_kunci(self, variabel: tk.StringVar) -> None:
        path = filedialog.askopenfilename(
            parent=self,
            title="Pilih file kunci",
            filetypes=[("Kunci PEM", "*.pem"), ("Semua berkas", "*.*")],
        )
        if path:
            variabel.set(path)

    def _pilih_folder(self, variabel: tk.StringVar) -> None:
        path = filedialog.askdirectory(parent=self, title="Pilih folder hasil")
        if path:
            variabel.set(path)

    # ------------------------------------------------------------------
    # Eksekusi latar belakang
    # ------------------------------------------------------------------

    def _progres(self, fraksi: float) -> None:
        self._antrean.put(("progres", float(fraksi)))

    def _mulai(self, kerja, status: str) -> None:
        if self._sibuk:
            return
        self._antrean = queue.Queue()
        self._set_sibuk(True)
        self.status_var.set(status)
        self.progress["value"] = 0
        threading.Thread(target=self._bungkus(kerja), daemon=True).start()
        self.after(80, self._pantau)

    def _bungkus(self, kerja):
        def jalan():
            try:
                self._antrean.put(("selesai", kerja()))
            except KesalahanSistemEnkripsi as kesalahan:
                self._antrean.put(("gagal", str(kesalahan)))
            except Exception as kesalahan:  # noqa: BLE001 - tampilkan apa adanya
                self._antrean.put(
                    ("gagal", f"{type(kesalahan).__name__}: {kesalahan}")
                )

        return jalan

    def _pantau(self) -> None:
        try:
            while True:
                jenis, isi = self._antrean.get_nowait()
                if jenis == "progres":
                    self.progress["value"] = isi
                elif jenis == "selesai":
                    self.progress["value"] = 1.0
                    self.status_var.set("Selesai.")
                    self._set_sibuk(False)
                    self._bersihkan_passphrase()
                    self._tampilkan_hasil(isi)
                elif jenis == "gagal":
                    self.progress["value"] = 0
                    self.status_var.set("Gagal.")
                    self._set_sibuk(False)
                    messagebox.showerror("Gagal", isi, parent=self)
        except queue.Empty:
            pass
        if self._sibuk:
            self.after(80, self._pantau)

    def _set_sibuk(self, sibuk: bool) -> None:
        self._sibuk = sibuk
        keadaan = "disabled" if sibuk else "normal"
        for tombol in self._tombols:
            tombol.configure(state=keadaan)

    def _bersihkan_passphrase(self) -> None:
        self.var_pass_kunci.set("")
        self.var_pass_kunci2.set("")
        self.var_enc_pass.set("")
        self.var_dek_pass.set("")

    # ------------------------------------------------------------------
    # Aksi
    # ------------------------------------------------------------------

    def _buat_kunci(self) -> None:
        path = self.var_kunci_path.get().strip()
        bit = int(self.var_bit.get())
        passphrase = self.var_pass_kunci.get()
        ulangi = self.var_pass_kunci2.get()

        if not path:
            messagebox.showwarning("Perhatian", "Tentukan lokasi file kunci.", parent=self)
            return
        if len(passphrase) < key_manager.PANJANG_MIN_PASSPHRASE:
            messagebox.showwarning(
                "Perhatian",
                f"Passphrase minimal {key_manager.PANJANG_MIN_PASSPHRASE} karakter.",
                parent=self,
            )
            return
        if passphrase != ulangi:
            messagebox.showwarning(
                "Perhatian", "Passphrase dan konfirmasi tidak sama.", parent=self
            )
            return

        timpa = False
        if Path(path).exists():
            if not messagebox.askyesno(
                "File kunci sudah ada",
                f"{path} sudah ada.\n\nTimpa kunci lama? "
                "Berkas yang sudah terenkripsi dengan kunci lama tidak akan "
                "bisa dibuka lagi.",
                parent=self,
            ):
                return
            timpa = True

        def kerja():
            kunci = key_manager.buat_kunci(path, passphrase, bit=bit, timpa=timpa)
            return {
                "jenis": "kunci",
                "path": path,
                "bit": kunci.key_size,
                "fingerprint": key_manager.fingerprint_sha256(kunci),
            }

        self._mulai(kerja, "Membuat kunci RSA ... (bisa beberapa detik)")

    def _enkripsi(self) -> None:
        sumber = Path(self.var_enc_berkas.get().strip())
        kunci_path = self.var_enc_kunci.get().strip()
        passphrase = self.var_enc_pass.get()

        if not sumber.is_file():
            messagebox.showwarning(
                "Perhatian", "Pilih berkas yang akan dienkripsi.", parent=self
            )
            return
        ukuran = sumber.stat().st_size
        if ukuran > mesin.BATAS_UKURAN_BYTES:
            messagebox.showwarning(
                "Berkas terlalu besar",
                f"Ukuran berkas {metadata.format_ukuran_detail(ukuran)} melebihi "
                f"batas {metadata.format_ukuran_detail(mesin.BATAS_UKURAN_BYTES)}.\n\n"
                "Pilih berkas yang lebih kecil untuk dienkripsi.",
                parent=self,
            )
            return
        if not kunci_path:
            messagebox.showwarning("Perhatian", "Tentukan file kunci.", parent=self)
            return

        tujuan = Path(str(sumber) + ".enc")
        if tujuan.exists() and not messagebox.askyesno(
            "Berkas hasil sudah ada",
            f"{tujuan.name} sudah ada. Timpa?",
            parent=self,
        ):
            return
        if tujuan.exists():
            try:
                tujuan.unlink()
            except OSError as kesalahan:
                messagebox.showerror("Gagal", str(kesalahan), parent=self)
                return

        hapus = bool(self.var_hapus.get())
        if hapus and not messagebox.askyesno(
            "Hapus berkas asli",
            "Berkas asli akan dihapus SETELAH enkripsi diverifikasi.\n\n"
            "Tanpa file kunci + passphrase, data tidak dapat dipulihkan.\n\n"
            "Lanjutkan?",
            icon="warning",
            parent=self,
        ):
            return

        meta_path = metadata.path_meta_default(tujuan)
        laporan_path = laporan.path_laporan_default(tujuan)
        self._laporan_terakhir = None
        self.tombol_laporan.configure(state="disabled")

        def kerja():
            kunci = key_manager.muat_kunci(kunci_path, passphrase)
            hasil = mesin.enkripsi_berkas(
                sumber,
                tujuan,
                kunci,
                path_meta=str(meta_path),
                path_log=LOG,
                path_laporan=str(laporan_path),
                progres=self._progres,
            )
            if hapus:
                mesin.hapus_asli_setelah_verifikasi(
                    str(sumber), str(tujuan), kunci, progres=self._progres
                )
                metadata.catat_log(LOG, "HAPUS-ASLI", str(sumber), hasil.ukuran_bytes)
            return hasil

        self._mulai(kerja, "Mengenkripsi ...")

    def _dekripsi(self) -> None:
        sumber = Path(self.var_dek_berkas.get().strip())
        kunci_path = self.var_dek_kunci.get().strip()
        passphrase = self.var_dek_pass.get()
        folder = self.var_dek_folder.get().strip()

        if not sumber.is_file():
            messagebox.showwarning(
                "Perhatian", "Pilih berkas .enc yang akan didekripsi.", parent=self
            )
            return
        if not kunci_path:
            messagebox.showwarning("Perhatian", "Tentukan file kunci.", parent=self)
            return

        try:
            info = mesin.baca_info_berkas(sumber)
        except KesalahanSistemEnkripsi as kesalahan:
            messagebox.showerror("Berkas tidak valid", str(kesalahan), parent=self)
            return

        nama = Path(info["nama"]).name or "hasil"
        tujuan = (Path(folder) / nama) if folder else (sumber.parent / nama)
        if tujuan.resolve() == sumber.resolve():
            messagebox.showerror(
                "Gagal",
                "Berkas hasil tidak boleh menimpa berkas .enc sumber.",
                parent=self,
            )
            return
        if tujuan.exists() and not messagebox.askyesno(
            "Berkas hasil sudah ada",
            f"{tujuan.name} sudah ada. Timpa?",
            parent=self,
        ):
            return
        if tujuan.exists():
            try:
                tujuan.unlink()
            except OSError as kesalahan:
                messagebox.showerror("Gagal", str(kesalahan), parent=self)
                return

        meta_path = metadata.path_meta_default(sumber)

        def kerja():
            kunci = key_manager.muat_kunci(kunci_path, passphrase)
            return mesin.dekripsi_berkas(
                sumber,
                tujuan,
                kunci,
                path_meta=str(meta_path),
                path_log=LOG,
                progres=self._progres,
            )

        self._mulai(kerja, "Mendekripsi ...")

    # ------------------------------------------------------------------
    # Hasil
    # ------------------------------------------------------------------

    def _unduh_laporan(self) -> None:
        """Simpan salinan laporan HTML ke lokasi pilihan pengguna."""
        if not (self._laporan_terakhir and self._laporan_terakhir.is_file()):
            self.tombol_laporan.configure(state="disabled")
            messagebox.showwarning(
                "Perhatian",
                "Belum ada laporan. Enkripsi berkas terlebih dahulu.",
                parent=self,
            )
            return

        tujuan = filedialog.asksaveasfilename(
            parent=self,
            title="Unduh laporan hasil enkripsi",
            defaultextension=".html",
            initialfile=self._laporan_terakhir.name,
            filetypes=[("Laporan HTML", "*.html"), ("Semua berkas", "*.*")],
        )
        if not tujuan:
            return

        try:
            shutil.copyfile(self._laporan_terakhir, tujuan)
        except OSError as kesalahan:
            messagebox.showerror(
                "Gagal",
                f"Laporan tidak dapat disimpan:\n{kesalahan}",
                parent=self,
            )
            return

        messagebox.showinfo(
            "Laporan disimpan",
            f"Laporan berhasil diunduh ke:\n{tujuan}",
            parent=self,
        )

    def _tampilkan_hasil(self, hasil) -> None:
        if isinstance(hasil, dict) and hasil.get("jenis") == "kunci":
            teks = (
                f"Kunci berhasil dibuat\n\n"
                f"Lokasi      : {hasil['path']}\n"
                f"Algoritma   : RSA-{hasil['bit']}\n"
                f"Fingerprint :\n"
                f"{key_manager.format_fingerprint(hasil['fingerprint'])}\n\n"
                "Simpan file kunci dan passphrase di tempat aman."
            )
            self.info_kunci.configure(state="normal")
            self.info_kunci.delete("1.0", "end")
            self.info_kunci.insert("1.0", teks)
            self.info_kunci.configure(state="disabled")
            messagebox.showinfo("Kunci dibuat", teks, parent=self)
            return

        baris = [
            f"Berkas asli  : {hasil.berkas_masuk}",
            f"Berkas hasil : {hasil.berkas_keluar}",
        ]
        try:
            ukuran_hasil = Path(hasil.berkas_keluar).stat().st_size
            baris.append(f"Ukuran hasil : {metadata.format_ukuran(ukuran_hasil)}")
        except OSError:
            pass
        baris.extend(
            [
                f"Durasi       : {hasil.durasi_detik:.3f} detik",
                f"Throughput   : {hasil.throughput_mbps:.2f} MB/s",
            ]
        )
        if hasil.durasi_enkripsi_detik is not None:
            baris.append(
                f"Durasi enkripsi: {hasil.durasi_enkripsi_detik:.3f} detik"
            )
        if hasil.path_meta:
            baris.append(f"Metadata     : {hasil.path_meta}")
        if hasil.path_laporan:
            baris.append(f"Laporan      : {hasil.path_laporan}")
            self._laporan_terakhir = Path(hasil.path_laporan)
            if self._laporan_terakhir.is_file():
                self.tombol_laporan.configure(state="normal")
        if hasil.path_log:
            baris.append(f"Log          : {hasil.path_log}")

        baris.append("")
        baris.append(
            "Laporan HTML dapat disimpan/diunduh lewat tombol "
            "'Unduh Laporan (HTML)'."
        )
        messagebox.showinfo("Selesai", "\n".join(baris), parent=self)


def main() -> None:
    aplikasi = Aplikasi()
    aplikasi.mainloop()


if __name__ == "__main__":
    main()
