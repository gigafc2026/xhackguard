# XHackGuard - Panduan Singkat (Bahasa Indonesia)

Aplikasi desktop Windows untuk memeriksa **source code aplikasi/web milik Anda
sendiri** dan melaporkan bug, error, serta kelemahan keamanannya. Setiap temuan
disertai penyebab, dampaknya, dan cara memperbaikinya.

Semua fitur berbentuk **plugin**, jadi bisa ditambah atau diperbarui kapan saja
tanpa mengubah program utamanya.

---

## 1. Cara menjalankan

1. Install **Python 3.9 atau lebih baru** dari
   <https://www.python.org/downloads/windows/>.
   Saat instalasi, centang **"Add python.exe to PATH"**.
2. Klik dua kali **`XHackGuard.bat`**.
3. Klik **Folder...**, pilih folder source code aplikasi Anda.
4. Klik **Run Scan**.
5. Klik dua kali pada baris hasil temuan untuk melihat detail, potongan kode
   Anda sendiri, dan saran perbaikannya.
6. Klik **Export Report** untuk menyimpan laporan.

Tidak ada paket tambahan yang perlu diinstal. Aplikasi hanya memakai Python
standar (`tkinter` sudah termasuk di Python untuk Windows).

---

## 2. Tab di dalam aplikasi

| Tab | Fungsi |
|---|---|
| **Scan** | Isi path target, filter file, pilih level keparahan minimum, centang modul yang mau dijalankan |
| **Findings** | Daftar temuan. Bisa diurutkan dan difilter. Double-click untuk detail lengkap |
| **PoC** | Verifikasi aktif ke URL yang Anda miliki, lengkap dengan request dan artefak |
| **Host Scan** | Scan host eksternal (read-only): port TCP, banner protokol, CVE opsional, dan kartu Jalur Masuk (CVE dan paparan) |
| **Host Diff** | Banding dua file `host-report.json` tanpa scan jaringan; bisa menyimpan `host-diff.json` dan `host-diff.md` |
| **Modules** | Daftar semua plugin yang terpasang beserta versi dan statusnya |
| **Log** | Catatan proses scan: jumlah file, waktu per modul, error |
| **About** | Penjelasan singkat dan tombol buka folder plugin |

### Host Scan dan Host Diff lewat GUI

1. Buka tab **Host Scan**.
2. Isi **Target** (hostname, IP, atau CIDR milik Anda). **Scope file** opsional.
3. Kosongkan **Ports** untuk port TCP umum, atau isi daftar seperti `21,445,3389,3306`.
4. Atur **Output folder** bila perlu. Kosong berarti `host_out/`.
5. Centang **Match CVEs** untuk kartu CVE. **Offline cache only** memakai cache lokal tanpa unduhan. Kartu paparan (RDP, SMB, FTP, Telnet, database) tetap dibuat tanpa CVE.
6. Klik **Run Host Scan**. Tombol **Stop** menghentikan scan dan menyimpan hasil sebagian.
7. Lihat hasil di sub-tab **Open Ports** dan **Jalur Masuk**. Pilih baris untuk detail.
8. Klik **Open output folder** atau **Open Markdown** untuk membuka `host-report.json` dan `host-report.md`.
9. Untuk membandingkan, buka tab **Host Diff**, pilih laporan lama dan baru, isi folder output bila ingin menyimpan file diff, lalu klik **Compare Reports**.

Scan host hanya boleh dijalankan ke host yang Anda miliki atau kelola. Tidak ada exploit, login, brute force, atau perubahan target.

Daftar cek manual singkat untuk kedua tab ada di `docs/CHECKLIST-HOSTSCAN-GUI.md`.

---

## 3. Modul yang sudah tersedia

| Modul | Yang dideteksi |
|---|---|
| Hardcoded Secrets | API key (AWS, Google, Stripe, Slack, GitHub, dll), private key, password yang ditulis langsung di kode, kredensial di connection string |
| High-Entropy Detector | Token/secret acak yang tidak punya nama pengenal |
| Injection & Data Flow | SQL injection, command injection, SSTI, deserialisasi tidak aman, path traversal, SSRF, open redirect, upload file berbahaya |
| Broken Access Control | JWT tidak diverifikasi, role yang bisa diubah dari request, mass assignment, IDOR, session fixation, CSRF, login tanpa proteksi |
| XSS | Reflected XSS per bahasa, DOM sink (`innerHTML`, `document.write`), raw HTML di React/Vue/Angular, template autoescape dimatikan |
| Configuration | Debug mode di produksi, CORS salah, TLS verification dimatikan, kripto lemah (MD5, DES, ECB, IV statis), header keamanan tidak ada, `.env`/`.git` ikut ter-deploy |
| Dependency | Versi dependency yang punya CVE, versi tidak di-pin, lockfile tidak ada, script `postinstall` npm |

Bahasa yang dipahami: PHP, JavaScript, TypeScript, Python, Java, Kotlin, C#,
Go, Ruby, Rust, Swift, plus HTML/template, SQL, shell, Docker, Terraform, dan
semua format config umum.

---

## 4. Menambah atau memperbarui fitur nanti

Ini bagian terpenting dari desainnya: **fitur baru tidak perlu menyentuh
program inti.** Cukup tambah folder di dalam `plugins/`.

```
plugins/
└── cek_baru_saya/
    ├── __init__.py        <- def get_plugins(): return [CekBaru()]
    └── cek_baru_saya.py   <- class CekBaru(Plugin): ...
```

Langkahnya:

1. Copy folder `plugins\example_plugin` dan ganti namanya.
2. Ubah `id`, `name`, `version`, dan isi method `run()`.
3. Buka aplikasi, tekan **Reload Plugins**.
4. Modul baru langsung muncul di tab Modules dan di checklist tab Scan.

Panduan API lengkap (metadata, `ScanContext`, model `Finding`, aturan presisi
dan performa, cara testing) ada di **`docs\PLUGIN_GUIDE.md`**.

Contoh plugin yang benar-benar berfungsi ada di `plugins\example_plugin\`,
lengkap dengan komentar.

---

## 5. Cara membaca hasilnya

* **Critical / High** - kelemahan nyata dengan jalur eksploitasi yang jelas.
  Perbaiki sebelum rilis.
* **Medium** - perlu kondisi lain untuk jadi berbahaya, atau lapisan pertahanan
  yang hilang.
* **Low / Info** - hardening. Perbaiki kalau ada waktu.

Setiap temuan adalah **petunjuk hasil pembacaan kode**, bukan eksploit yang
sudah terbukti. Aplikasi ini tidak pernah mengirim request ke server Anda dan
tidak pernah mengubah file. Konfirmasi manual setiap temuan; teks temuannya
menjelaskan apa yang harus dicek dan bagaimana memverifikasinya.

---

## 6. Format laporan

| Format | Kegunaan |
|---|---|
| **HTML** | Satu file mandiri. Buka di browser mana pun, bisa offline. Cocok untuk klien atau lampiran tiket |
| **Markdown** | Tempel ke pull request, issue GitHub, atau dokumentasi |
| **JSON** | Untuk diproses program lain, atau bandingkan dua scan untuk membuktikan perbaikan |
| **SARIF 2.1.0** | Untuk GitHub code scanning, Azure DevOps, dan CI lainnya |

---

## 7. Mode command line (untuk CI)

```cmd
python main.py --scan C:\projects\mysite
python main.py --scan . --html laporan.html --md laporan.md
python main.py --list-plugins
python main.py --self-test
```

Contoh untuk pipeline, gagal kalau ada temuan high ke atas:

```cmd
XHackGuard-CLI.bat --scan %CD% --min-severity high --sarif hasil.sarif
```

---

## 8. Menjalankan test

```cmd
run_tests.bat
```

Menjalankan enam kelompok test: deteksi, exporter, presisi, layout, GUI, dan
performa. Semua harus PASS.

Test yang paling penting adalah `tests\test_detection_quality.py`: ia memastikan
kode yang **sudah benar** tidak menghasilkan temuan critical/high sama sekali.
Scanner yang sering salah tuduh lebih buruk daripada tidak ada scanner.

---

## 9. Catatan dan batasan

* Ini analisis statis. Ia membaca kode, bukan menyerang server yang berjalan.
* Tabel CVE di modul dependency adalah daftar offline yang dikurasi. Untuk
  cakupan CVE penuh, jalankan juga `pip-audit`, `npm audit`, atau `osv-scanner`.
* File binary, bundle minified, dan folder vendor (`node_modules`, `vendor`,
  `dist`, `.git`) dilewati.
* Scan bersifat read-only. Tidak ada yang ditulis ke folder yang Anda scan.

---

## 10. Ruang lingkup

Hanya scan kode yang Anda miliki atau yang Anda punya izin untuk diperiksa.
Aplikasi ini tidak melakukan request jaringan dan tidak menyerang apa pun.
