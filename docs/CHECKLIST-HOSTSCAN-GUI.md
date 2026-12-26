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
      `host-diff.json` dan `host-diff.md` ada, dan **Open output folder**
      membuka folder itu.
- [ ] Isi **JSON report (optional)** dan **MD report (optional)** dengan path
      lain, lalu klik **Compare Reports**. Kedua file tertulis dan status
      menyebut path-nya.
- [ ] Pilih file lama dan baru yang sama. Status "No differences between the
      two reports." dan tabel kosong.
- [ ] **Copy result** menyalin ringkasan diff. Tempel di editor untuk
      memeriksa.
- [ ] Bandingkan dengan CLI:
      `python main.py --hostscan-diff OLD NEW --hostscan-out host_out/diff`.
      Hitungan dan baris perubahan sama dengan tabel GUI.
- [ ] Jalankan CLI dengan `--hostscan-json` dan `--hostscan-md` ke path yang
      sama seperti langkah GUI di atas. Isi file harus setara.
