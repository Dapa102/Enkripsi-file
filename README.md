# Sistem Enkripsi Berkas

Aplikasi Python untuk **mengenkripsi berkas** dengan enkripsi hibrida
**AES-256-GCM + RSA-3072-OAEP**. Berkas asli diubah menjadi berkas `.enc`
yang hanya dapat dibuka kembali dengan **file kunci `.pem`** dan
**passphrase**-nya. Setiap proses enkripsi dan dekripsi **diukur durasinya**
dan dicatat ke console, header berkas `.enc`, metadata `.json`, serta log
`riwayat.log`.

Tersedia dua antarmuka:

- **CLI** — dijalankan dari terminal, cocok untuk otomasi dan pengujian.
- **Web Streamlit** — antarmuka di browser dengan tab Kunci, Enkripsi, dan Dekripsi.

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
| Enkripsi hibrida | Isi berkas dengan **AES-256-GCM**, kunci AES dibungkus **RSA-3072-OAEP-SHA256** |
| Kunci `.pem` berpassphrase | Kunci privat disimpan sebagai PKCS#8 terenkripsi (`BestAvailableEncryption`) dengan izin file `0600` |
| Deteksi manipulasi | Tag GCM + SHA-256 memastikan berkas tidak diubah; header (nama, ukuran, algoritma, chunk) ikut diautentikasi |
| Streaming | Diproses per chunk (default 1 MB) tanpa memuat seluruh isi ke memori, hingga batas 20 MiB |
| Batas ukuran | Berkas yang dienkripsi maksimal **20 MiB** (20.971.520 byte); berkas lebih besar ditolak sebelum proses dimulai |
| Laporan HTML | Setelah enkripsi berhasil, dibuat laporan `.html` mandiri (status, hash, algoritma, fingerprint kunci) yang dapat disimpan/diunduh |
| Pencatatan durasi | Durasi & throughput muncul di console, header `.enc`, metadata `.json`, dan `riwayat.log` |
| Metadata terpisah | Satu berkas `namafile.enc.meta.json` yang diperbarui saat dekripsi |
| CLI + Web | Terminal dan antarmuka web Streamlit berbagi mesin yang sama |
| Berkas hasil terpusat | Semua hasil enkripsi/dekripsi disimpan di folder `keluaran/` dan dapat diunduh dari browser |
| Hapus berkas asli (opsional) | Nonaktif secara default; pada mode unggah browser, salinan kerja di server baru dihapus **setelah** hasil enkripsi diverifikasi |
| Uji otomatis | 20 tes `unittest` mencakup roundtrip, batas ukuran, laporan, passphrase salah, kunci salah, berkas diubah, metadata, dan log |

---

## Prasyarat

- **Python 3.10+** (dikembangkan dan diuji dengan Python 3.12)
- Library [`cryptography`](https://cryptography.io/) versi 41 atau lebih baru
- Library [`streamlit`](https://streamlit.io/) versi 1.31 atau lebih baru untuk antarmuka web

---

## Instalasi

```bash
cd sistem-enkripsi-file

# (disarankan) virtual environment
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

Tiga langkah inti: buat kunci, enkripsi, dekripsi.

```bash
# 1) Buat kunci.pem (passphrase diminta dua kali, minimal 8 karakter)
python3 main.py buat-kunci --keluaran kunci.pem

# 2) Enkripsi berkas -> laporan.pdf.enc + .meta.json + laporan .html
python3 main.py enkripsi laporan.pdf --kunci kunci.pem

# 3) Dekripsi kembali -> laporan.pdf di folder yang sama
python3 main.py dekripsi laporan.pdf.enc --kunci kunci.pem
```

Contoh keluaran enkripsi:

```text
✓ Enkripsi selesai
  Berkas asli       : /home/user/laporan.pdf (1.00 MB)
  Berkas terenkripsi: /home/user/laporan.pdf.enc (1.00 MB)
  Algoritma         : RSA-3072-OAEP-SHA256 + AES-256-GCM
  Durasi            : 0.005 detik
  Throughput        : 188.04 MB/s
  SHA-256 asli      : e22a40fb1b2e24a00856993a922c035eea6bd34d5f87f026b1bd0b285755c328
  Metadata          : /home/user/laporan.pdf.enc.meta.json
  Laporan           : /home/user/laporan.pdf.enc.laporan.html
  Log               : riwayat.log
```

Untuk memakai antarmuka web:

```bash
streamlit run app.py
```

Browser akan terbuka di `http://localhost:8501`. Berkas hasil disimpan di
folder `keluaran/` dan dapat diunduh dari halaman hasil.

> **Penting:** file `kunci.pem` dan passphrase adalah satu-satunya cara membuka
> data. **Tidak ada mekanisme pemulihan.** Simpan keduanya di tempat aman dan
> jangan pernah mengunggah `kunci.pem` ke internet.

---

## Panduan CLI

Semua perintah dijalankan dari akar proyek:

```bash
python3 main.py <perintah> [opsi]
```

### `buat-kunci`

```bash
python3 main.py buat-kunci --keluaran kunci.pem
```

| Opsi | Default | Keterangan |
|---|---|---|
| `--keluaran` | `kunci.pem` | Lokasi file kunci yang dibuat |
| `--bit` | `3072` | Panjang kunci RSA: `2048`, `3072`, `4096` |
| `--timpa` | mati | Timpa file kunci bila sudah ada |

Kunci dibuat dengan `--bit 3072` (disarankan). Passphrase diminta lewat
`getpass`, tidak pernah menjadi argumen agar tidak tersimpan di riwayat shell.
Passphrase minimal **8 karakter** dan harus diketik dua kali.

### `info-kunci`

```bash
python3 main.py info-kunci --kunci kunci.pem
```

Menampilkan algoritma, fingerprint SHA-256 kunci publik, dan status proteksi.
Berguna untuk memastikan file kunci yang benar sebelum dekripsi.

### `enkripsi`

```bash
python3 main.py enkripsi laporan.pdf --kunci kunci.pem
```

| Opsi | Default | Keterangan |
|---|---|---|
| `berkas` | — | Berkas yang akan dienkripsi |
| `--kunci` | `kunci.pem` | Lokasi file kunci |
| `--keluaran` | `<berkas>.enc` | Nama berkas hasil |
| `--chunk-mb` | `1` | Ukuran chunk pemrosesan (MB) |
| `--hapus-asli` | mati | Tawarkan hapus berkas asli setelah verifikasi |
| `--timpa` | mati | Timpa berkas hasil bila sudah ada |
| `--log` | `riwayat.log` | Lokasi log riwayat |
| `--laporan` | `<berkas>.enc.laporan.html` | Lokasi laporan HTML hasil enkripsi |

- Berkas asli **tidak dihapus** secara default.
- Berkas yang lebih besar dari **20 MiB (20.971.520 byte)** ditolak sebelum
  passphrase diminta; tidak ada berkas `.enc` yang terbentuk.
- Metadata JSON dan laporan HTML ditulis otomatis di samping berkas hasil.
- Jika `--hapus-asli` dipakai, sistem menanyakan konfirmasi `y/N`, lalu
  **mendekripsi uji** hasil enkripsi untuk memastikan tag GCM dan SHA-256
  cocok. Berkas asli hanya dihapus bila verifikasi berhasil.

#### Laporan hasil enkripsi

Setiap enkripsi yang berhasil menghasilkan satu berkas HTML mandiri, misalnya
`laporan.pdf.enc.laporan.html`. Laporan berisi status **BERHASIL**, nama dan
ukuran berkas, durasi, throughput, SHA-256 isi asli, algoritma, serta
fingerprint kunci publik.

- Buka laporan di peramban, lalu gunakan **Cetak → Simpan sebagai PDF** bila
  membutuhkan PDF.
- Di CLI, lokasi laporan dapat diubah dengan `--laporan hasil/laporan.html`.
- Di antarmuka web, gunakan tombol **Unduh laporan HTML** atau pratinjau
  laporan pada bagian hasil enkripsi.

### `dekripsi`

```bash
python3 main.py dekripsi laporan.pdf.enc --kunci kunci.pem
```

| Opsi | Default | Keterangan |
|---|---|---|
| `berkas` | — | Berkas `.enc` yang akan didekripsi |
| `--kunci` | `kunci.pem` | Lokasi file kunci |
| `--keluaran` | folder `.enc` | Folder (akhiri `/`) atau nama berkas hasil |
| `--timpa` | mati | Timpa berkas hasil bila sudah ada |
| `--log` | `riwayat.log` | Lokasi log riwayat |

- Tanpa `--keluaran`, nama asli dari header dipakai dan disimpan di folder
  yang sama dengan berkas `.enc`.
- Jika `--keluaran` berupa **folder yang ada** atau diakhiri `/`, nama asli
  dipakai di dalam folder tersebut.
- Selain itu, `--keluaran` dianggap **nama berkas hasil**.
- Hasil dekripsi diverifikasi terhadap SHA-256 di header. Bila berbeda,
  berkas hasil setengah jadi dihapus dan perintah gagal.

Contoh:

```bash
# simpan ke folder "pulih/"
python3 main.py dekripsi laporan.pdf.enc --kunci kunci.pem --keluaran pulih/

# simpan dengan nama lain
python3 main.py dekripsi laporan.pdf.enc --kunci kunci.pem --keluaran salinan.pdf
```

### Passphrase salah

CLI memberi **3 kesempatan**. Setelah itu perintah berhenti dengan pesan
`Terlalu banyak percobaan passphrase salah.` Passphrase tidak pernah
ditulis ke log.

---

## Panduan Web (Streamlit)

Jalankan:

```bash
streamlit run app.py
```

Streamlit akan menjalankan server lokal dan membuka browser di
`http://localhost:8501`. Halaman memiliki tiga tab:

1. **Kunci**
   - Tentukan nama file kunci (default `kunci.pem`).
   - Pilih panjang RSA (default 3072).
   - Isi passphrase dan ulangi.
   - Klik **Buat Kunci Baru**. Fingerprint akan ditampilkan dan file `.pem`
     dapat diunduh.

2. **Enkripsi**
   - Unggah berkas yang akan dienkripsi melalui browser.
   - Unggah file kunci `.pem` dan isi passphrase.
   - Centang *"Hapus berkas asli setelah verifikasi"* bila diinginkan
     (nonaktif secara default). Karena berkas berasal dari unggahan browser,
     yang dihapus adalah salinan kerja di server; berkas asli di komputer Anda
     tidak berubah.
   - Klik **Enkripsi Berkas**. Progress bar berjalan selama proses.
   - Setelah selesai, tersedia tombol unduh untuk berkas `.enc`, metadata
     JSON, dan laporan HTML, serta pratinjau laporan.

3. **Dekripsi**
   - Unggah berkas `.enc` dan file kunci `.pem`, lalu isi passphrase.
   - Header berkas ditampilkan lebih dahulu (nama asli, ukuran, algoritma).
   - Klik **Dekripsi Berkas**. Hasil dapat diunduh dari halaman hasil.

Semua berkas hasil disimpan di folder `keluaran/` di akar proyek. Passphrase
disamarkan dan dibersihkan otomatis setelah operasi berhasil. Aplikasi ini
dirancang untuk dijalankan di `localhost`; jangan membukanya ke jaringan publik
tanpa autentikasi dan HTTPS.

---

## Berkas yang Dihasilkan

### 1. Berkas terenkripsi `namafile.enc`

Berisi header biner, ciphertext, dan tag autentikasi:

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

Bagian header yang diketahui saat enkripsi (magic, versi, ukuran kunci, nama,
ukuran asli, ukuran chunk) diikat sebagai *Additional Authenticated Data* GCM,
sehingga perubahan header ikut terdeteksi.

### 2. Metadata `namafile.enc.meta.json`

Ditulis saat enkripsi dan **diperbarui** saat dekripsi:

```json
{
  "versi": 1,
  "berkas": {
    "nama_asli": "data.bin",
    "ukuran_asli_bytes": 1048576,
    "sha256_asli": "e22a40fb1b2e24a00856993a922c035eea6bd34d5f87f026b1bd0b285755c328",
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

Metadata ditulis secara atomik (file sementara lalu `rename`) agar tidak
korup bila proses berhenti di tengah.

### 3. Log `riwayat.log`

Satu baris per operasi, format:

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

RSA hanya dapat mengenkripsi data sangat pendek (untuk RSA-3072-OAEP-SHA256
maksimal sekitar 318 byte). Berkas berukuran kilobyte sampai puluhan megabyte
tidak mungkin dienkripsi langsung dengan RSA. Karena itu digunakan pendekatan
hibrida:

1. Kunci AES-256 dan nonce 12 byte dibuat **acak untuk setiap berkas**.
2. Isi berkas dienkripsi dengan **AES-256-GCM** per chunk.
3. Kunci AES dibungkus dengan **kunci publik RSA** pemilik.
4. Saat dekripsi, kunci privat RSA membuka bungkus kunci AES, lalu isi
   berkas didekripsi dan diverifikasi.

Dengan cara ini kecepatan AES dan keamanan kunci asimetris didapat sekaligus.

### Alur enkripsi

```text
berkas asli
    │
    ├─► SHA-256 (disimpan di header)
    │
    └─► AES-256-GCM (nonce acak) ──► ciphertext ──► tag GCM
                                              │
kunci AES acak ──► RSA-OAEP (kunci publik) ───┤
                                              ▼
                        header + wrapped key + ciphertext + tag
                                    │
                                    ▼
                              namafile.enc
```

### Alur dekripsi

```text
namafile.enc
    │
    ├─► baca header (nama, ukuran, SHA-256, nonce, wrapped key)
    │
    ├─► RSA-OAEP (kunci privat) ──► kunci AES
    │
    ├─► AES-256-GCM dekripsi + verifikasi tag
    │
    ├─► cek SHA-256 hasil == header
    │
    └─► berkas asli dipulihkan
```

### Pencatatan durasi

Durasi diukur dengan `time.perf_counter()` di sekitar proses kriptografi dan
I/O, lalu dicatat di **empat tempat**:

1. Hasil di CLI/web
2. Header `.enc` (durasi enkripsi, ikut terbaca saat dekripsi)
3. Metadata `.json`
4. `riwayat.log`

Throughput dihitung sebagai `ukuran / durasi` dalam MB/s (1 MB = 1024×1024 B).

---

## Keamanan dan Batasan

### Yang sudah diterapkan

- **AES-256-GCM** memberi kerahasiaan sekaligus autentikasi; manipulasi satu
  bit pada ciphertext atau tag membuat dekripsi gagal.
- **RSA-OAEP-SHA256** untuk membungkus kunci AES.
- **Salt + PBKDF2** (melalui `BestAvailableEncryption` dari library
  `cryptography`) melindungi kunci privat dengan passphrase.
- **Nonce acak 12 byte** untuk setiap berkas.
- **SHA-256** memverifikasi isi hasil dekripsi.
- **Header diautentikasi** sebagai AAD GCM.
- File kunci ditulis dengan izin **0600** dan secara atomik.
- Antarmuka web Streamlit dirancang untuk penggunaan lokal; berkas unggahan
  diproses di komputer yang sama dan salinan sementara dibersihkan setelah
  operasi selesai.
- Passphrase tidak pernah masuk argumen CLI, log, atau metadata.
- Berkas hasil ditulis ke file sementara di direktori tujuan; bila gagal,
  berkas setengah jadi dihapus.

### Batasan penting

- **Ukuran berkas yang dienkripsi dibatasi 20 MiB (20.971.520 byte).**
  Berkas yang lebih besar ditolak sebelum proses dimulai; ubah
  `BATAS_UKURAN_BYTES` di `crypto_engine.py` bila batas perlu berbeda.
- **Passphrase atau `kunci.pem` hilang = data hilang permanen.** Tidak ada
  backdoor atau mekanisme pemulihan. Selalu buat cadangan kunci.
- Model kunci adalah **satu pengguna**: satu kunci privat dipakai untuk
  enkripsi dan dekripsi. Skema ini bukan untuk banyak penerima.
- **`--hapus-asli` bukan penghapusan aman.** Pada HDD/SSD, sisa data masih
  mungkin dipulihkan dengan alat forensik; gunakan enkripsi disk bila perlu.
- **Metadata `.json` tidak dienkripsi.** Nama berkas, ukuran, hash, dan waktu
  dapat dibaca siapa pun yang memiliki berkas `.enc` dan `.json`. Jangan
  menaruh informasi sensitif pada nama berkas.
- **Durasi enkripsi di header tidak diautentikasi** karena nilainya baru
  diketahui setelah proses selesai. Ini hanya informasi, bukan data keamanan.
- Kunci RSA-3072 dan AES-256 kuat untuk saat ini, tetapi **bukan
  post-quantum**. Untuk kebutuhan jangka sangat panjang, pertimbangkan
  algoritma pasca-kuantum.
- Aplikasi ini berorientasi edukasi/tugas dan belum diaudit secara
  kriptografis untuk produksi.

---

## Struktur Proyek

```text
sistem-enkripsi-file/
├── main.py              # CLI: buat-kunci, info-kunci, enkripsi, dekripsi
├── app.py               # Antarmuka web Streamlit (3 tab)
├── crypto_engine.py     # Format .enc, streaming AES-GCM, RSA-OAEP, batas 20 MiB, timing
├── key_manager.py       # Pembuatan/pemuatan kunci PEM berpassphrase
├── laporan.py           # Laporan HTML hasil enkripsi (bisa disimpan/diunduh)
├── metadata.py          # Metadata JSON atomik + log riwayat
├── errors.py            # Exception khusus dengan pesan berbahasa Indonesia
├── requirements.txt     # cryptography>=41.0, streamlit>=1.31
├── README.md
├── keluaran/            # (dibuat otomatis) berkas hasil dari antarmuka web
└── tests/
    └── test_sistem.py   # 20 tes unittest
```

Alur dependensi: `main.py` dan `app.py` → `crypto_engine.py` →
`laporan.py`, `key_manager.py`, `metadata.py`, `errors.py`.

---

## Menjalankan Pengujian

```bash
python3 -m unittest discover -s tests -v
```

Cakupan tes:

| Tes | Yang diverifikasi |
|---|---|
| Roundtrip teks | Isi berkas identik setelah enkripsi → dekripsi |
| Roundtrip biner 10 MB | Streaming chunk berjalan benar |
| Berkas kosong | Berkas 0 byte tetap valid |
| Batas ukuran | 20 MiB diterima; 20 MiB + 1 byte ditolak tanpa membuat `.enc` |
| Laporan HTML | Berisi status BERHASIL, SHA-256, dan algoritma; tidak memuat passphrase |
| Kunci berpassphrase | PEM berheader `ENCRYPTED PRIVATE KEY`; tanpa passphrase ditolak |
| Passphrase salah | Ditolak dengan `PassphraseSalah` |
| Kunci berbeda | Dekripsi dengan kunci lain ditolak |
| Berkas diubah | Satu byte diubah → `IntegritasGagal`, hasil setengah jadi dihapus |
| Header diubah | Perubahan nama di header terdeteksi |
| Bukan berkas `.enc` | Ditolak dengan `FormatTidakValid` |
| Berkas tujuan ada | Tidak menimpa tanpa izin; `FileExistsError` |
| Metadata & log | Durasi enkripsi/dekripsi tercatat, passphrase tidak bocor |
| Hapus berkas asli | Hanya terjadi setelah verifikasi berhasil |

Hasil yang diharapkan:

```text
Ran 20 tests in 1.374s

OK
```

---

## Pemecahan Masalah

| Gejala | Penyebab & solusi |
|---|---|
| `ModuleNotFoundError: No module named 'cryptography'` | Jalankan `pip install -r requirements.txt` (pastikan virtualenv aktif) |
| `ModuleNotFoundError: No module named 'streamlit'` | Jalankan `pip install -r requirements.txt`, lalu cek dengan `python3 -c "import streamlit"` |
| `streamlit: command not found` | Aktifkan virtualenv atau jalankan `python3 -m streamlit run app.py` |
| Port `8501` sudah dipakai | Jalankan `streamlit run app.py --server.port 8502` |
| `Passphrase salah. Sisa percobaan: 2.` | Ketik ulang passphrase. Setelah 3 kali perintah berhenti |
| `Passphrase salah atau file kunci rusak.` | Pastikan file `.pem` tidak korup dan passphrase benar |
| `Kunci privat tidak cocok dengan berkas .enc ini.` | File kunci bukan pasangan berkas `.enc` tersebut |
| `Verifikasi gagal: berkas telah diubah/rusak...` | Berkas `.enc` termodifikasi/terpotong, atau kunci/passphrase salah |
| `Berkas sudah ada: ... (gunakan --timpa)` | Tambahkan `--timpa` bila memang ingin menimpa |
| `Berkas bukan berkas .enc yang valid.` | File yang dipilih bukan hasil enkripsi sistem ini |
| `GetPassWarning: Can not control echo` | Muncul saat passphrase di-*pipe* (mis. untuk otomasi); pada terminal normal tidak muncul |
| Halaman web tidak terbuka otomatis | Buka `http://localhost:8501` secara manual di browser |
| Berkas di komputer tidak terhapus dari antarmuka web | Browser tidak dapat menghapus berkas lokal; opsi hapus hanya berlaku untuk salinan kerja di server |

---

## FAQ

**Apakah berkas asli otomatis terhapus?**
Tidak. Default-nya berkas asli dipertahankan. Gunakan `--hapus-asli` (CLI)
atau centang opsi serupa di antarmuka web; pada mode unggah browser, yang
dihapus adalah salinan kerja di server setelah hasil enkripsi diverifikasi.
Berkas asli di komputer Anda tidak berubah.

**Bisakah membuka `.enc` tanpa `kunci.pem`?**
Tidak. Tanpa kunci privat dan passphrase yang benar, isi tidak dapat
dipulihkan. Ini memang tujuan enkripsi.

**Bisakah berkas didekripsi di komputer lain?**
Bisa, dengan syarat membawa berkas `.enc`, file `kunci.pem`, dan mengetahui
passphrase-nya. Metadata `.json` tidak wajib untuk dekripsi, tetapi ikut
diperbarui bila ada.

**Apakah file `kunci.pem` aman dibagikan?**
Tidak. File itu berisi kunci privat. Perlakukan seperti password. Jika ingin
memberi orang lain kemampuan membuka data, bagikan kunci secara aman atau
buat kunci terpisah untuk mereka.

**Bisakah mengenkripsi folder?**
Belum. Kemas folder menjadi `.zip`/`.tar` terlebih dahulu, lalu enkripsi
arsipnya.

**Mengapa ada dua berkas (`.enc` dan `.json`)?**
`.enc` berisi data terenkripsi, sedangkan `.json` menyimpan metadata yang
mudah dibaca manusia untuk audit dan pencatatan durasi. Berkas `.json` dapat
dihapus tanpa memengaruhi kemampuan dekripsi.

**Apakah durasi enkripsi memengaruhi keamanan?**
Tidak. Durasi hanya informasi performa. Keamanan ditentukan oleh kunci,
nonce, dan tag autentikasi.

**Bagaimana cara membuat cadangan yang benar?**
Simpan `kunci.pem` di tempat aman (mis. password manager atau media offline),
dan simpan passphrase secara terpisah. Uji dekripsi pada salinan berkas
sebelum menghapus berkas asli.

---

## Lisensi

Proyek contoh untuk keperluan pembelajaran. Silakan gunakan dan modifikasi
sesuai kebutuhan.
