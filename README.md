# SecureXchange (Flask + SQLite + Symmetric Encryption)

Aplikasi web untuk upload, store, share, encrypt, dan decrypt laporan/file secara aman menggunakan encryption simetris (AES, DES, RC4) dengan mode non-ECB (CBC/CFB/OFB/CTR). Database: SQLite.

## Main Feature
- Registrasi dan Login user (password di-hash, tidak disimpan plaintext)
- Upload file (Excel .xlsx/.xls dan gambar) lalu terenkripsi di server
- Menyimpan ciphertext ke file storage dan ke Database (kolom `ciphertext`)
- Berbagi (share) file ke user lain via kontrol akses Database (simulasi)
- Decrypt dan unduh file hanya oleh user berhak (owner atau penerima share)
- Pencatatan performa (waktu enkripsi/dekripsi, ukuran in/out) dan ditampilkan di Dashboard

## Tech Specs
- Python (Flask)
- SQLite
- PyCryptodome (AES, DES, RC4, scrypt KDF)
- HTML/CSS (Jinja2 Templates)

## Project Structure
```
SecureXchange/
  app.py
  config.py
  requirements.txt
  database.db
  utils/
    crypto_utils.py
    db_utils.py
  templates/
    shared.html, index.html, login.html, register.html,
    dashboard.html, upload.html, decrypt.html
  static/
    style.css
    uploads/  # penyimpanan file terenkripsi (dibuat otomatis)
```

## Requirements
- Python 3.10+ (Very Reccommend)
- pip terbaru (`python -m pip install --upgrade pip`)

## Installation (Windows)
1) Install dependencies langsung di sistem:
```powershell
pip install -r requirements.txt
```

2) Run App:
```powershell
python app.py
```

4) Buka di browser: `http://127.0.0.1:5000/`

## Config (optional)
Variabel konfigurasi dapat diatur via environment variables atau langsung change `config.py`:
- `SECRET_KEY`: kunci Flask session (default random tiap start)
- `DATABASE_PATH`: path file SQLite (default `./database.db`)
- `UPLOAD_FOLDER`: folder penyimpanan berkas terenkripsi (default `./static/uploads`)
- `MAX_CONTENT_LENGTH`: batas ukuran upload (default 20MB)

Contoh (PowerShell):
```powershell
$env:SECRET_KEY = "ganti_dengan_random_bytes"
$env:MAX_CONTENT_LENGTH = "41943040"  # 40MB
python app.py
```

## Cara Pakai
1) Registrasi Account baru (opsional upload avatar)
2) Login dengan username dan password
3) Masukkan "Passphrase Enkripsi" saat login (ini berfungsi sebagai kunci sesi untuk enkripsi/dekripsi; tidak disimpan di DB)
4) Upload file melalui menu Upload:
   - Pilih algoritma: AES / DES / RC4
   - Pilih mode (non-ECB) untuk AES/DES: CBC/CFB/OFB/CTR (RC4 abaikan mode)
   - Sistem akan:
     - Derivasi key dari passphrase via scrypt (salt random)
     - Enkripsi file (+ PKCS#7 untuk CBC)
     - Simpan ciphertext ke file storage dan Database
5) Share file (di Dashboard bagian "File Saya"): masukkan username receiver
6) Receiver/owner dapat Decrypt/Download file (sistem akan memverifikasi akses dan mendekripsi di server, lalu mengirim hasilnya sebagai download)
7) Lihat tabel "Perbandingan Performa" di Dashboard (nilai rata-rata dari operasi yang sudah terjadi)

## Detail Cryptografi
- Algoritma: AES-256, DES, RC4
- Mode: CBC/CFB/OFB/CTR (untuk AES/DES). RC4 adalah stream cipher (tanpa mode block)
- KDF: `scrypt` dengan salt random 16 byte
- IV/Nonce:
  - AES/DES CBC/CFB/OFB: IV = ukuran block (AES 16 byte, DES 8 byte)
  - AES/DES CTR: nonce ringkas (AES 8 byte, DES 4 byte)
- Padding: PKCS#7 hanya untuk CBC
- Catatan: Mekanisme sharinhg saat ini hanya kontrol akses Database (simulasi). Pertukaran key cryptografi Asimetris dan digital signature dapat ditambahkan di masa depan.

## Batasan & Keamanan
- Passphrase hanya disimpan di session (RAM) dan tidak ditulis ke DB. Jika session hilang, dekripsi tidak dapat dilakukan sampai login ulang dan memasukkan passphrase yang sama.
- Jangan hard-code kunci di source code. Gunakan passphrase unik per user/sesi.
- Produksi: gunakan HTTPS, proxy terkonfigurasi, CSRF protection, rate-limiting, audit logging, dan rotasi kunci/secret.

## Troubleshooting
- Error build PyCryptodome: coba upgrade toolchain
```powershell
python -m pip install --upgrade pip setuptools wheel
pip install --upgrade pycryptodome
```
- Upload ditolak: cek batas `MAX_CONTENT_LENGTH` dan extension file (Excel/gambar)
- Dekripsi gagal: pastikan passphrase sesi saat ini sama dengan passphrase yang digunakan saat encryption