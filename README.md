# Sistem Enkripsi Berkas

Aplikasi Python untuk **mengenkripsi berkas** dengan enkripsi hibrida
**AES-256-GCM + RSA-OAEP-SHA256**. Setiap pembuatan kunci menghasilkan
**dua berkas**:

- **kunci publik** (`kunci.pub.pem`) — dipakai untuk **enkripsi**, aman
  dibagikan, tidak membutuhkan passphrase;
- **kunci privat** (`kunci.pem`) — dipakai untuk **dekripsi**, rahasia,
  dilindungi passphrase.

Tersedia dua antarmuka:

- **CLI** — untuk otomasi dan pengujian.
- **Web Streamlit** — dashboard, kunci, enkripsi, dan dekripsi di browser,
  mendukung **banyak berkas sekaligus** dan **arsip ZIP**.

---

## Daftar Isi

1. [Fitur](#fitur)
2. [Prasyarat](#prasyarat)
3. [Instalasi](#instalasi)
4. [Mulai Cepat](#mulai-cepat)
5. [Panduan CLI](#panduan-cli)
6. [Panduan Web (Streamlit)](#panduan-web-streamlit)
7. [Berkas yang Dihasilkan](#berkas-yang-dihasilkan)
8. [Cara Kerja](#cara-kerja)
9. [Keamanan dan Batasan](#keamanan-dan-batasan)
10. [Struktur Proyek](#struktur-proyek)
11. [Menjalankan Pengujian](#menjalankan-pengujian)
12. [Pemecahan Masalah](#pemecahan-masalah)
13. [FAQ](#faq)

---

## Fitur

| Fitur | Keterangan |
|---|---|
| Enkripsi hibrida | Isi berkas dengan **AES-256-GCM**, kunci AES dibungkus **RSA-OAEP-SHA256** |
| Pasangan kunci | Generate otomatis kunci publik + privat; enkripsi hanya butuh kunci publik |
| Kunci privat berpassphrase | PKCS#8 terenkripsi (`BestAvailableEncryption`), izin file `0600` |
| Enkripsi banyak berkas | Satu unggahan bisa berisi banyak berkas sekaligus |
| Dukungan ZIP | Isi `.zip` diekstrak otomatis (struktur folder dipadatkan) |
| Batas ukuran | Maks **20 MiB per berkas**; total isi satu ZIP juga maks 20 MiB |
| Pembatalan batch | Satu berkas melebihi batas / ZIP tidak valid → seluruh batch dibatalkan |
| Nama unik | Nama hasil yang bentrok otomatis diberi akhiran `(1)`, `(2)`, ... |
| Dashboard | Statistik operasi, grafik harian, riwayat, dan isi folder keluaran |
| Deteksi manipulasi | Tag GCM + SHA-256; header ikut diautentikasi |
| Streaming | Diproses per chunk (default 1 MB) tanpa memuat seluruh isi ke memori |
| Metadata | Satu berkas `namafile.enc.meta.json`, diperbarui saat dekripsi |
| CLI + Web | Berbagi mesin kripto yang sama |
| Uji otomatis | **49 tes** `unittest` (kunci, batch, ZIP, dashboard, integritas) |

---

## Prasyarat

- **Python 3.10+** (diuji dengan Python 3.12)
- [`cryptography`](https://cryptography.io/) >= 41
- [`streamlit`](https://streamlit.io/) >= 1.31 (untuk antarmuka web)

---

## Instalasi

```bash
cd sistem-enkripsi-file

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

Cek instalasi:

```bash
python3 main.py --help
python3 -c "import streamlit; print('Streamlit', streamlit.__version__)"
```

---

## Mulai Cepat

```bash
# 1) Buat pasangan kunci: kunci.pem + kunci.pub.pem
python3 main.py buat-kunci --keluaran kunci.pem

# 2) Enkripsi dengan KUNCI PUBLIK (tanpa passphrase)
python3 main.py enkripsi laporan.pdf --kunci kunci.pub.pem

# 3) Dekripsi dengan KUNCI PRIVAT (passphrase diminta)
python3 main.py dekripsi laporan.pdf.enc --kunci kunci.pem
```

Contoh keluaran enkripsi:

```text
[1/1] ✓ laporan.pdf -> laporan.pdf.enc (1.00 MB, 0.005 detik)

✓ Selesai: 1 berhasil.
```

Contoh keluaran pembuatan kunci:

```text
✓ Pasangan kunci berhasil dibuat
  Kunci publik  : /home/user/kunci.pub.pem
    (untuk enkripsi, aman dibagikan, tanpa passphrase)
  Kunci privat  : /home/user/kunci.pem
    (untuk dekripsi, rahasia, dilindungi passphrase, izin 0600)
  Algoritma     : RSA-3072
  Fingerprint   :
    AB:CD:EF:...
```

Untuk memakai antarmuka web:

```bash
streamlit run app.py
```

Browser terbuka di `http://localhost:8501`. Berkas hasil disimpan di folder
`keluaran/` dan dapat diunduh dari halaman hasil atau dashboard.

> **Penting:** kunci privat + passphrase adalah satu-satunya cara membuka
> data. **Tidak ada mekanisme pemulihan.** Kunci publik boleh dibagikan;
> kunci privat tidak.

### Memakai kunci dari versi lama

Versi lama hanya menghasilkan `kunci.pem`. Turunkan kunci publiknya dengan:

```bash
python3 main.py ekspor-publik --kunci kunci.pem --keluaran kunci.pub.pem
```

Passphrase diminta sekali. Setelah itu enkripsi memakai `kunci.pub.pem`,
sedangkan dekripsi tetap memakai `kunci.pem`. Berkas `.enc` lama tidak berubah.

---

## Panduan CLI

```bash
python3 main.py <perintah> [opsi]
```

### `buat-kunci`

```bash
python3 main.py buat-kunci --keluaran kunci.pem
```

| Opsi | Default | Keterangan |
|---|---|---|
| `--keluaran` | `kunci.pem` | Lokasi kunci privat; publik otomatis `<nama>.pub.pem` |
| `--bit` | `3072` | Panjang kunci RSA: `2048`, `3072`, `4096` |
| `--timpa` | mati | Timpa pasangan kunci bila sudah ada |

Passphrase diminta lewat `getpass` (minimal 8 karakter, diketik dua kali) dan
tidak pernah menjadi argumen shell.

### `info-kunci`

```bash
python3 main.py info-kunci --kunci kunci.pem
python3 main.py info-kunci --kunci kunci.pub.pem --publik
```

Menampilkan algoritma dan fingerprint SHA-256. Fingerprint kunci publik dan
privat dari pasangan yang sama selalu identik.

### `ekspor-publik`

```bash
python3 main.py ekspor-publik --kunci kunci.pem --keluaran kunci.pub.pem
```

| Opsi | Default | Keterangan |
|---|---|---|
| `--kunci` | `kunci.pem` | Kunci privat lama |
| `--keluaran` | `<nama>.pub.pem` | Lokasi kunci publik hasil |
| `--timpa` | mati | Timpa kunci publik bila sudah ada |

### `enkripsi`

```bash
python3 main.py enkripsi laporan.pdf --kunci kunci.pub.pem
python3 main.py enkripsi a.txt b.txt foto.jpg --kunci kunci.pub.pem
python3 main.py enkripsi arsip.zip --kunci kunci.pub.pem
```

| Opsi | Default | Keterangan |
|---|---|---|
| `berkas` | — | Satu atau banyak berkas, atau `.zip` |
| `--kunci` | `kunci.pub.pem` | Lokasi **kunci publik** |
| `--keluaran` | `<berkas>.enc` | Nama hasil; hanya untuk satu berkas |
| `--chunk-mb` | `1` | Ukuran chunk pemrosesan (MB) |
| `--hapus-asli` | mati | Tawarkan hapus berkas asli setelah verifikasi |
| `--timpa` | mati | Timpa berkas hasil |
| `--log` | `riwayat.log` | Lokasi log riwayat |

- Enkripsi **tidak meminta passphrase** karena hanya memakai kunci publik.
- Berkas >20 MiB, ZIP tidak valid, atau total isi ZIP >20 MiB membatalkan
  seluruh batch sebelum satu berkas pun diproses.
- Nama hasil yang bentrok otomatis diberi akhiran `(1)`, `(2)`, ...
- `--hapus-asli` hanya menghapus berkas yang diberikan langsung (bukan entri
  ZIP), setelah hasil enkripsi didekripsi uji dan SHA-256 cocok.

### `dekripsi`

```bash
python3 main.py dekripsi laporan.pdf.enc --kunci kunci.pem
python3 main.py dekripsi *.enc --kunci kunci.pem
python3 main.py dekripsi arsip-enc.zip --kunci kunci.pem
```

| Opsi | Default | Keterangan |
|---|---|---|
| `berkas` | — | Satu atau banyak `.enc`, atau `.zip` berisi `.enc` |
| `--kunci` | `kunci.pem` | Lokasi **kunci privat** |
| `--keluaran` | folder asal | Folder (akhiri `/`) atau nama hasil; hanya satu berkas |
| `--timpa` | mati | Timpa berkas hasil |
| `--log` | `riwayat.log` | Lokasi log riwayat |

- Nama hasil diambil dari header `.enc`; duplikat diberi akhiran otomatis.
- Header semua berkas diperiksa lebih dahulu. Bila ada yang bukan `.enc`
  valid atau berisi data >20 MiB, seluruh batch dibatalkan.
- Hasil diverifikasi terhadap SHA-256 header; bila gagal, berkas setengah
  jadi dihapus.

### Passphrase salah

CLI memberi **3 kesempatan**. Setelah itu perintah berhenti dengan pesan
`Terlalu banyak percobaan passphrase salah.` Passphrase tidak pernah ditulis
ke log.

---

## Panduan Web (Streamlit)

```bash
streamlit run app.py
```

Halaman memiliki empat tab:

### 1. Dashboard

- Kartu ringkasan: total operasi, enkripsi, dekripsi, data diproses,
  rata-rata throughput, jumlah dan ukuran berkas keluaran.
- Filter rentang tanggal, jenis aksi, dan pencarian nama berkas.
- Grafik aktivitas harian dan throughput harian.
- Tabel riwayat operasi.
- Daftar isi folder `keluaran` dengan unduhan per berkas dan
  **Unduh semua sebagai ZIP** (batas aman 200 MB).
- Berkas kunci `.pem` tidak ditampilkan dan tidak ikut diunduh.

### 2. Kunci

- Tentukan nama kunci privat (default `kunci.pem`).
- Pilih panjang RSA (default 3072).
- Isi dan ulangi passphrase.
- Klik **Buat Pasangan Kunci**.
- Hasil menampilkan dua tombol unduh: kunci publik dan kunci privat, plus
  fingerprint SHA-256.

### 3. Enkripsi

- Unggah **banyak berkas** atau **satu/lebih ZIP**.
- Unggah **kunci publik** (`.pub.pem`). Passphrase tidak diminta.
- Tabel unggahan menampilkan ukuran dan isi ZIP; berkas >20 MB ditandai.
- Opsi hapus salinan kerja setelah verifikasi dan timpa hasil.
- Tombol enkripsi dinonaktifkan bila ada berkas yang tidak valid.
- Setelah selesai, setiap berkas punya tombol unduh `.enc` dan metadata.

### 4. Dekripsi

- Unggah banyak `.enc` atau ZIP berisi `.enc`.
- Unggah **kunci privat** dan isi passphrase.
- Header semua berkas ditampilkan/diperiksa lebih dahulu.
- Hasil dekripsi dapat diunduh per berkas.

Semua berkas hasil disimpan di folder `keluaran/`. Passphrase disamarkan dan
dibersihkan otomatis setelah operasi berhasil. Aplikasi dirancang untuk
`localhost`; jangan membukanya ke jaringan publik tanpa autentikasi dan HTTPS.

---

## Berkas yang Dihasilkan

### 1. Berkas terenkripsi `namafile.enc`

| Bagian | Ukuran | Keterangan |
|---|---|---|
| `MAGIC` | 8 B | `ENCFILE1` |
| Versi, flag | 2 B | Versi format saat ini `1` |
| Ukuran kunci | 2 B | Mis. `3072` |
| Panjang nama | 2 B | Panjang nama asli (UTF-8) |
| Nama asli | bervariasi | Hanya nama berkas, bukan path |
| Ukuran asli | 8 B | `uint64` little-endian |
| SHA-256 asli | 32 B | Untuk verifikasi isi |
| Nonce | 12 B | Acak, unik per berkas |
| Durasi enkripsi | 8 B | `float64`, satuan detik |
| Ukuran chunk | 4 B | `uint32` |
| Panjang kunci terbungkus | 2 B | `uint16` |
| Kunci AES terbungkus | 384 B | Untuk RSA-3072 |
| Ciphertext | = ukuran asli | Hasil AES-GCM |
| Tag GCM | 16 B | Deteksi manipulasi |

Header yang diketahui saat enkripsi diikat sebagai *Additional Authenticated
Data* GCM, sehingga perubahan header ikut terdeteksi.

### 2. Metadata `namafile.enc.meta.json`

```json
{
  "versi": 1,
  "berkas": {
    "nama_asli": "data.bin",
    "ukuran_asli_bytes": 1048576,
    "sha256_asli": "e22a40fb...",
    "algoritma": {
      "kunci": "RSA-3072-OAEP-SHA256",
      "isi": "AES-256-GCM",
      "ukuran_chunk_bytes": 1048576
    },
    "berkas_terenkripsi": "data.bin.enc",
    "ukuran_terenkripsi_bytes": 1049064
  },
  "enkripsi": {
    "pada": "2026-12-14T19:45:49+07:00",
    "durasi_detik": 0.005318,
    "throughput_mbps": 188.044
  },
  "dekripsi": {
    "pada": "2026-12-14T19:45:56+07:00",
    "durasi_detik": 0.00679,
    "throughput_mbps": 147.27
  }
}
```

Metadata ditulis secara atomik dan **tidak dienkripsi**. Jangan menaruh
informasi sensitif pada nama berkas.

### 3. Log `riwayat.log`

```text
waktu | aksi | keterangan | ukuran | durasi | throughput
```

Contoh:

```text
2026-12-14T19:45:49+07:00 | ENKRIPSI | data.bin -> data.bin.enc | 1.00 MB | 0.005 detik | 188.04 MB/s
2026-12-14T19:45:56+07:00 | DEKRIPSI | data.bin.enc -> data.bin | 1.00 MB | 0.007 detik | 147.27 MB/s
```

Passphrase, kunci, dan isi berkas **tidak pernah** dicatat ke log.

---

## Cara Kerja

### Mengapa hibrida?

RSA hanya dapat mengenkripsi data sangat pendek (RSA-3072-OAEP-SHA256 maksimal
sekitar 318 byte). Karena itu:

1. Kunci AES-256 dan nonce 12 byte dibuat **acak untuk setiap berkas**.
2. Isi berkas dienkripsi dengan **AES-256-GCM** per chunk.
3. Kunci AES dibungkus dengan **kunci publik RSA**.
4. Saat dekripsi, kunci privat RSA membuka bungkus kunci AES.

### Alur enkripsi

```text
kunci publik ──► RSA-OAEP ──► membungkus kunci AES
                                      │
berkas asli ──► SHA-256              │
     │                               ▼
     └──► AES-256-GCM ──► header + wrapped key + ciphertext + tag
                                      │
                                      ▼
                                namafile.enc
```

### Alur dekripsi

```text
namafile.enc
    ├─► baca header
    ├─► RSA-OAEP (kunci privat) ──► kunci AES
    ├─► AES-256-GCM dekripsi + verifikasi tag
    ├─► cek SHA-256 hasil == header
    └─► berkas asli dipulihkan
```

### Pencatatan durasi

Durasi diukur dengan `time.perf_counter()` dan dicatat di hasil CLI/web,
header `.enc`, metadata `.json`, dan `riwayat.log`. Throughput dihitung
`ukuran / durasi` dalam MB/s (1 MB = 1024×1024 B).

---

## Keamanan dan Batasan

### Yang sudah diterapkan

- **AES-256-GCM** memberi kerahasiaan sekaligus autentikasi.
- **RSA-OAEP-SHA256** untuk membungkus kunci AES.
- **Salt + PBKDF2** melindungi kunci privat dengan passphrase.
- **Pemisahan kunci**: enkripsi hanya membutuhkan kunci publik, sehingga kunci
  privat tidak perlu diunggah ke halaman enkripsi.
- **Nonce acak 12 byte** untuk setiap berkas.
- **SHA-256** memverifikasi isi hasil dekripsi.
- **Header diautentikasi** sebagai AAD GCM.
- Kunci privat ditulis `0600`, kunci publik `0644`, keduanya atomik.
- Passphrase tidak pernah masuk argumen CLI, log, atau metadata.
- **ZIP aman**: hanya nama dasar yang dipakai (anti zip-slip), entri
  berpassword ditolak, total isi dibatasi untuk mencegah zip bomb.
- Berkas hasil ditulis ke file sementara; bila gagal, berkas setengah jadi
  dihapus.

### Batasan penting

- **Ukuran berkas yang dienkripsi dibatasi 20 MiB (20.971.520 byte).** Batas
  yang sama berlaku untuk total isi satu ZIP. Ubah `BATAS_UKURAN_BYTES` di
  `crypto_engine.py` bila perlu.
- **Kunci privat atau passphrase hilang = data hilang permanen.** Tidak ada
  backdoor atau mekanisme pemulihan.
- Model kunci adalah **satu pengguna**: satu pasangan kunci untuk satu pemilik.
  Siapa pun yang memegang kunci publik dapat mengenkripsi berkas untuk Anda.
- **`--hapus-asli` bukan penghapusan aman.** Sisa data masih mungkin
  dipulihkan dengan alat forensik.
- **Metadata `.json` tidak dienkripsi.** Nama, ukuran, hash, dan waktu dapat
  dibaca siapa pun yang memiliki berkasnya.
- **Durasi enkripsi di header tidak diautentikasi** karena nilainya baru
  diketahui setelah proses selesai.
- RSA-3072 dan AES-256 kuat untuk saat ini, tetapi **bukan post-quantum**.
- Aplikasi ini berorientasi edukasi dan belum diaudit untuk produksi.

---

## Struktur Proyek

```text
sistem-enkripsi-file/
├── main.py              # CLI: buat-kunci, info-kunci, ekspor-publik, enkripsi, dekripsi
├── app.py               # Antarmuka web Streamlit (Dashboard, Kunci, Enkripsi, Dekripsi)
├── crypto_engine.py     # Format .enc, streaming AES-GCM, RSA-OAEP, batas 20 MiB
├── key_manager.py       # Pasangan kunci publik/privat, passphrase, fingerprint
├── batch_input.py       # Multi-berkas + ZIP, validasi ukuran, dedupe nama
├── statistik.py         # Parsing riwayat.log + pemindaian folder untuk dashboard
├── metadata.py          # Metadata JSON atomik + log riwayat
├── errors.py            # Exception khusus dengan pesan berbahasa Indonesia
├── .streamlit/
│   └── config.toml      # Tema Streamlit + batas unggahan server
├── requirements.txt     # cryptography>=41.0, streamlit>=1.31
├── README.md
├── keluaran/            # (dibuat otomatis) berkas hasil dari antarmuka web
└── tests/
    ├── test_sistem.py   # kunci, roundtrip, integritas, metadata, hapus asli
    ├── test_batch.py    # multi-berkas, ZIP, batas ukuran, zip-slip, dedupe
    └── test_statistik.py# parsing log, agregasi, pemindaian folder
```

Alur dependensi: `main.py` dan `app.py` → `crypto_engine.py`,
`batch_input.py`, `statistik.py`, `key_manager.py`, `metadata.py`,
`errors.py`.

---

## Menjalankan Pengujian

```bash
python3 -m unittest discover -s tests -v
```

Cakupan utama:

| Tes | Yang diverifikasi |
|---|---|
| Pasangan kunci | Dua berkas dibuat, header PEM benar, izin 0600/0644 |
| Fingerprint | Publik dan privat dari pasangan sama menghasilkan hash sama |
| Ekspor publik | Kunci publik dapat diturunkan dari kunci privat lama |
| Roundtrip | Teks, biner 10 MB, dan berkas kosong |
| Batas ukuran | 20 MiB diterima; 20 MiB + 1 byte ditolak |
| Batch | Banyak berkas, dedupe nama, pembatalan seluruh batch |
| ZIP | Ekstraksi, folder dipadatkan, zip-slip, zip bomb, password, ZIP kosong |
| Integritas | Perubahan ciphertext/header, kunci berbeda, file bukan `.enc` |
| Metadata & log | Durasi tercatat, passphrase tidak bocor |
| Dashboard | Parsing log (termasuk baris rusak), agregasi, filter, pindai folder |
| Hapus asli | Hanya setelah verifikasi berhasil |

Hasil yang diharapkan:

```text
Ran 49 tests in ~1s

OK
```

---

## Pemecahan Masalah

| Gejala | Penyebab & solusi |
|---|---|
| `ModuleNotFoundError: No module named 'cryptography'` | `pip install -r requirements.txt` |
| `ModuleNotFoundError: No module named 'streamlit'` | `pip install -r requirements.txt` |
| `streamlit: command not found` | Aktifkan venv atau `python3 -m streamlit run app.py` |
| Port `8501` dipakai | `streamlit run app.py --server.port 8502` |
| `File yang diunggah adalah kunci privat...` | Tab Enkripsi butuh `.pub.pem`, bukan `kunci.pem` |
| `File kunci publik tidak ditemukan` | Buat pasangan baru atau jalankan `ekspor-publik` |
| `Passphrase salah. Sisa percobaan: 2.` | Ketik ulang; setelah 3 kali berhenti |
| `Kunci privat tidak cocok dengan berkas .enc ini.` | Kunci privat bukan pasangan berkas tersebut |
| `Verifikasi gagal: berkas telah diubah/rusak...` | `.enc` termodifikasi/terpotong, atau kunci salah |
| `Total isi ZIP ... melebihi batas` | Kecilkan isi ZIP; seluruh batch dibatalkan |
| `ZIP ... dilindungi password` | Buka password ZIP terlebih dahulu |
| `Berkas hasil berikut sudah ada` | Gunakan `--timpa` atau hapus berkas lama |
| `GetPassWarning` | Muncul saat passphrase di-pipe; pada terminal normal tidak |
| Berkas lokal tidak terhapus dari web | Opsi hapus hanya berlaku untuk salinan kerja di server |

---

## FAQ

**Apakah berkas asli otomatis terhapus?**
Tidak. Gunakan `--hapus-asli` (CLI) atau centang opsi serupa di web. Pada
unggahan browser, yang dihapus hanya salinan sementara di server.

**Bisakah membuka `.enc` tanpa kunci privat?**
Tidak. Tanpa kunci privat dan passphrase yang benar, isi tidak dapat
dipulihkan.

**Apa bedanya kunci publik dan privat?**
Kunci publik hanya bisa **mengenkripsi** dan aman dibagikan. Kunci privat
membuka data dan harus dirahasiakan. Keduanya dibuat berpasangan; fingerprint
keduanya sama.

**Apakah kunci publik bisa dipakai untuk dekripsi?**
Tidak. Secara matematis kunci publik tidak memiliki komponen rahasia yang
dibutuhkan untuk membuka bungkus kunci AES.

**Bisakah mengenkripsi folder?**
Bisa, kemas folder menjadi `.zip` (maksimal 20 MiB total isi) lalu unggah
ZIP tersebut. Struktur folder di dalam ZIP tidak dipertahankan; semua berkas
diekstrak dengan nama dasarnya.

**Mengapa hasil ZIP saya dibatalkan padahal ukuran ZIP kecil?**
Batas 20 MiB berlaku untuk **total isi setelah diekstrak**, bukan hanya
ukuran arsip terkompresi. Ini mencegah zip bomb.

**Mengapa ada dua berkas (`.enc` dan `.json`)?**
`.enc` berisi data terenkripsi; `.json` menyimpan metadata untuk audit dan
pencatatan durasi. `.json` boleh dihapus tanpa memengaruhi dekripsi.

**Bagaimana cara membuat cadangan yang benar?**
Simpan `kunci.pem` di tempat aman (password manager/media offline) dan
passphrase secara terpisah. Uji dekripsi pada salinan berkas sebelum menghapus
berkas asli.

---

## Lisensi

Proyek contoh untuk keperluan pembelajaran. Silakan gunakan dan modifikasi
sesuai kebutuhan.
