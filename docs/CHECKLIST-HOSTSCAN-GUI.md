# Daftar Cek Manual - Tab Host Scan dan Host Diff

Daftar singkat ini untuk menguji kedua tab GUI di mesin yang punya `tkinter`
(Windows dengan Python resmi, atau Linux dengan paket `python3-tk`).
CLI dan GUI memakai pipeline yang sama di `hostscan/service.py`, jadi hasil
keduanya harus setara untuk opsi yang sama.

## Persiapan

- [ ] `python -c "import tkinter"` selesai tanpa error.
- [ ] `python tests/smoke_gui.py` mencetak `GUI SMOKE TEST PASSED`.
- [ ] Siapkan target milik sendiri, misalnya `127.0.0.1` dengan satu layanan
      lokal (mis. server HTTP di port `8000`), atau VPS sendiri.
- [ ] Siapkan dua `host-report.json` yang berbeda (dari dua kali scan, atau
      satu file diubah manual).

## Host Scan

- [ ] Jalankan `python main.py`. Tab **Host Scan** muncul setelah **PoC**.
- [ ] Kosongkan **Target**, klik **Run Host Scan**. Muncul pesan error target
      dan tidak ada scan.
- [ ] Isi **Target** `127.0.0.1`, **Ports** `8000`, **Output folder** kosong.
      Klik **Run Host Scan**. Artefak masuk `host_out/`.
- [ ] Saat berjalan, sub-tab **Log** menampilkan baris Target, Scope, Ports,
      dan `open`. Setelah selesai, status berisi ringkasan.
- [ ] Sub-tab **Open Ports** dan **Jalur Masuk** terisi. Pilih baris
      **Open Ports**: detail menampilkan layanan, confidence, bukti, CVE (bila
      ada), dan nomor kartu Jalur Masuk.
- [ ] Pilih baris **Jalur Masuk**: detail menampilkan 6 langkah kartu
      (Visible, Entry point, Conditions, Impact, Safe evidence, Remediation).
- [ ] Tanpa **Match CVEs**, layanan berisiko (mis. SMB/RDP/FTP) tetap punya
      kartu paparan. Bila tidak ada kartu, panel Jalur Masuk menjelaskan
      "no CVE or exposure findings".
- [ ] Centang **Match CVEs** + **Offline cache only** dengan cache terisi.
      Ringkasan CVE muncul. Tanpa cache, Log menampilkan peringatan feed yang
      hilang (mis. `warning: NVD data unavailable ...`) tanpa traceback
      panjang.
- [ ] Klik **Stop** saat scan berjalan. Status "Stopping...", scan berhenti,
      laporan hasil sebagian tetap tersimpan, dan status memuat
      `STOPPED: partial results`.
- [ ] **Open output folder** membuka folder berisi `host-report.json` dan
      `host-report.md`. **Open Markdown** membuka `host-report.md`.
- [ ] **Copy summary** menyalin ringkasan. Tempel di editor untuk memeriksa.
- [ ] Isi **Output folder** relatif (mis. `host_out/uji`). Artefak ditulis di
      folder proyek.
- [ ] Isi **JSON report (optional)** dan **MD report (optional)** dengan path
      lain (mis. `laporan/scan.json` dan `laporan/scan.md`). Klik **Run Host
      Scan**. Kedua file tertulis dan path-nya muncul di Log.
- [ ] Isi **SARIF report (optional)** (mis. `laporan/scan.sarif`) dan pilih
      **Fail on** `any`. Bila ada kartu Jalur Masuk, status diawali `FAIL`,
      Log memuat `FAIL: fail-on=any`, file SARIF tertulis, dan valid JSON
      SARIF 2.1.0. Pilih `none` atau `high` pada scan paparan saja: status dan
      Log memuat `PASS` atau tidak ada baris `FAIL`.
- [ ] Jalankan CLI dengan `--hostscan-sarif` dan `--hostscan-fail-on`: exit
      code `1` saat ambang terlampaui dan `0` saat tidak.
- [ ] Isi **Baseline report (optional)** dengan `host-report.json` lama yang
      punya kartu Jalur Masuk, lalu jalankan scan ke target yang sama. Sub-tab
      **Accepted** menampilkan temuan yang diterima (endpoint, source,
      reason), kartu itu hilang dari **Jalur Masuk**, dan `fail-on` tidak
      menghitungnya. Status dan Log memuat `Baseline: entries=... accepted=...`.
- [ ] Isi **Exceptions file (optional)** dengan file JSON
      `{"exceptions": [{"host": ..., "port": ..., "rule": ..., "reason": ...}]}`
      atau file teks berisi baris `HOST PORT RULE [REASON]`. Temuan yang cocok
      muncul di **Accepted** dan tidak dihitung `fail-on`. Baris `*` cocok
      untuk semua host/port/rule.
- [ ] Isi file baseline/exception yang tidak ada atau rusak. Muncul pesan
      error, scan tidak berjalan, dan tidak ada laporan baru. Jalankan CLI
      dengan `--hostscan-baseline` dan `--hostscan-exceptions`: exit code `2`
      untuk file salah, `1`/`0` mengikuti temuan aktif untuk `fail-on`, dan
      laporan JSON/SARIF menandai temuan diterima (SARIF memakai
      `suppressions`).
- [ ] Pakai **Scope file** berisi host lain. Muncul pesan scope error dan tidak
      ada scan.
- [ ] Bandingkan dengan CLI:
      `python main.py --hostscan 127.0.0.1 --hostscan-ports 8000 --hostscan-out host_out/cli`.
      Isi `host-report.json` setara dengan hasil GUI (kecuali timestamp dan
      path).
- [ ] Jalankan CLI dengan `--hostscan-json` dan `--hostscan-md` ke path yang
      sama seperti langkah GUI di atas. Isi file harus setara.
- [ ] Siapkan layanan TLS dengan sertifikat self-signed (mis. server HTTPS
      lokal). Jalankan scan. Detail **Open Ports** menampilkan `TLS
      certificate:` dan baris `TLS check ...`; **Jalur Masuk** memuat kartu
      `Self-signed TLS certificate`. `host-report.json` dan `host-report.md`
      memuat certificate, checks, dan findings TLS.
- [ ] Bila tersedia, uji sertifikat kedaluwarsa, hostname tidak cocok, dan
      server yang menerima TLS 1.0/1.1. Kartu Jalur Masuk dan laporan memuat
      temuan `TLS certificate expired`, `TLS certificate hostname mismatch`,
      dan `Weak TLS protocol supported`.
- [ ] Jalankan CLI pada target TLS yang sama. Baris `TLS certificate:`,
      `TLS check ...`, dan ringkasan Jalur Masuk setara dengan GUI.
- [ ] Siapkan layanan HTTP biasa (tanpa redirect HTTPS) dan layanan HTTPS
      yang tidak mengirim header keamanan dan memakai cookie tanpa atribut.
      Jalankan scan. Detail **Open Ports** menampilkan `HTTP:`, `Version
      fingerprint:`, `Cookies:`, dan baris `HTTP check ...`. **Jalur Masuk**
      memuat temuan `HTTP does not redirect to HTTPS`, `Missing HTTP security
      headers`, `Cookie missing security attributes`, dan `HTTP version
      disclosed` sesuai respons. `host-report.json` dan `host-report.md`
      memuat blok `details.http`, judul halaman, dan temuan HTTP.
- [ ] Jalankan CLI pada target HTTP/HTTPS yang sama. Baris `HTTP:`, `HTTP
      check ...`, dan ringkasan Jalur Masuk setara dengan GUI.
- [ ] Jalankan scan dan buka **Open HTML** serta **Open CSV**. `host-report.html`
      berdiri sendiri (CSS tertanam, tanpa script atau aset eksternal) dan
      memuat ringkasan, host, TLS/HTTP check, CVE, Jalur Masuk, baseline, dan
      notes. `host-inventory.csv` memuat satu baris per port terbuka (host, IP,
      port, service, versi, TLS/HTTP, CVE, dan Jalur Masuk). Isi **HTML report
      (optional)** dan **CSV inventory (optional)** untuk menyalin ke path lain;
      di CLI pakai `--hostscan-html FILE` dan `--hostscan-csv FILE`.
- [ ] Buka **Open ZIP** atau periksa `host-report.zip` di folder output. Arsip
      berisi `host-report.json`, `host-report.md`, `host-report.html`,
      `host-inventory.csv`, dan `host-report.sarif`; isinya sama dengan file di
      folder. Isi **ZIP bundle (optional)** untuk menyalin arsip ke path lain;
      di CLI pakai `--hostscan-zip FILE`.
- [ ] Siapkan layanan SMTP, POP3, atau IMAP dengan STARTTLS dan sertifikat
      self-signed, atau PostgreSQL dengan SSLRequest (mis. server lokal).
      Jalankan scan. Pada port yang mendukung TLS, detail **Open Ports**
      menampilkan `STARTTLS:` atau `TLS:`, `TLS certificate:`, `TLS check
      ...`, dan detail `smtp_starttls=True`/`pop3_starttls=True`/
      `imap_starttls=True`/`postgres_tls=True`. **Jalur Masuk** memuat temuan
      `Self-signed TLS certificate` dan laporan JSON/Markdown menyimpan
      certificate, checks, dan findings. Bila STARTTLS tidak didukung, hasil
      banner tetap tampil tanpa `tls`.

## Host Diff

- [ ] Buka tab **Host Diff**.
- [ ] Kosongkan salah satu file, klik **Compare Reports**. Muncul pesan
      "Choose both...".
- [ ] Pilih file yang tidak ada atau JSON rusak. Muncul pesan error jelas dan
      tabel tidak berubah.
- [ ] Pilih laporan lama dan baru yang berbeda, **Output folder** kosong.
      Tabel menampilkan baris `+`/`-`/`~` untuk Ports, Services, CVE, KEV,
      EPSS; tidak ada file baru ditulis.
- [ ] Isi **Output folder**, klik **Compare Reports**. Status menyebut folder,
      `host-diff.json`, `host-diff.md`, `host-diff.html`, dan `host-diff.zip`
      ada, dan **Open output folder** membuka folder itu.
- [ ] Klik **Open HTML**. Browser membuka `host-diff.html` mandiri (CSS
      tertanam, tanpa script atau aset eksternal) berisi ringkasan, daftar
      perubahan, dan detail tiap area.
- [ ] Klik **Open ZIP**. Arsip `host-diff.zip` berisi `host-diff.json`,
      `host-diff.md`, dan `host-diff.html`.
- [ ] Isi **JSON report (optional)**, **MD report (optional)**, **HTML
      report (optional)**, dan **ZIP bundle (optional)** dengan path lain, lalu
      klik **Compare Reports**. Keempat file tertulis dan status menyebut
      path-nya.
- [ ] Pilih file lama dan baru yang sama. Status "No differences between the
      two reports." dan tabel kosong.
- [ ] **Copy result** menyalin ringkasan diff. Tempel di editor untuk
      memeriksa.
- [ ] Bandingkan dengan CLI:
      `python main.py --hostscan-diff OLD NEW --hostscan-out host_out/diff`.
      Hitungan dan baris perubahan sama dengan tabel GUI. Folder itu juga
      berisi `host-diff.html` dan `host-diff.zip`.
- [ ] Jalankan CLI dengan `--hostscan-json`, `--hostscan-md`,
      `--hostscan-html`, dan `--hostscan-zip` ke path yang sama seperti langkah
      GUI di atas. Isi file harus setara.
