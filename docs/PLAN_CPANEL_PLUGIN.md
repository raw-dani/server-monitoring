# Rencana Implementasi: Dukungan cPanel/WHM Plugin & Dual-Platform (cPanel + CyberPanel)

## 1. Tujuan & Prinsip Arsitektur

Mengembangkan **SHSM (Server Health & Security Monitoring)** agar dapat diinstal dan dikelola sebagai **Plugin resmi di WHM / cPanel** (serupa dengan pengalaman pengguna pada Imunify360 / ConfigServer CSF), **tanpa merusak atau memutus kompatibilitas pada server CyberPanel (Ubuntu/Debian)** yang sudah berjalan.

**Prinsip Utama:**
1. **Satu Codebase, Dua Panel (Core + Adapter Pattern)**: Inti SHSM (`CLI`, `shsm-watch`, `SQLite WAL`, `firewall auto-detect`, `FIM`, `malware/wordpress audit`, `report`, `alert`) tetap netral terhadap panel hosting.
2. **Deteksi Independen (Orthogonal Detection)**: Deteksi **Panel** (`/usr/local/cpanel` vs `/usr/local/CyberCP`), **OS** (`debian`/`Ubuntu` via `apt` vs `rhel`/`AlmaLinux` via `dnf`), **Web Server** (`Apache` vs `LiteSpeed`/`OpenLiteSpeed` vs `Nginx`), dan **MTA** (`Exim` vs `Postfix` vs `sendmail`) dipisahkan agar **cPanel di Ubuntu tanpa LiteSpeed** maupun **cPanel di AlmaLinux** sama-sama didukung penuh.
3. **Zero Port Terbuka Tambahan**: Antarmuka Web UI WHM berjalan di balik autentikasi resmi `cpsrvd` WHM (CGI / Unix socket lokal), tidak mengekspos port dashboard publik baru.
4. **Least Privilege**: Proses daemon dan collector tetap berjalan sebagai user non-root `shsm` dengan izin terukur di `/etc/sudoers.d/shsm`.

---

## 2. Arsitektur Sistem (Dual-Panel & Multi-OS)

```
┌──────────────────────────────────────────────────────────────────────────┐
│                         SHSM Core Engine (Python)                        │
│  CLI (`shsm`) | Daemon (`shsm-watch`) | SQLite WAL | Alerts & Reports    │
│  Firewall Auto-Detect (CSF / ipset / Firewalld / UFW / Fail2Ban)         │
└───────────────────────────────┬──────────────────────────────────────────┘
                                │ Deteksi Independen: Panel × OS × Web × MTA
            ┌───────────────────┴───────────────────┐
            ▼                                       ▼
┌───────────────────────────────┐   ┌──────────────────────────────────────┐
│    Adapter: CyberPanel        │   │       Adapter: cPanel / WHM          │
│ - OS: Ubuntu / Debian (apt)   │   │ - OS: Ubuntu LTS (apt) ATAU          │
│ - Web: OpenLiteSpeed (lsws)   │   │       AlmaLinux/Rocky/CL (dnf)       │
│ - Sites: CyberPanel DB        │   │ - Web: Apache EA4 (tanpa LSWS) atau  │
│ - Mail: Postfix / sendmail    │   │        LiteSpeed Ent. / ea-nginx     │
│ - PHP: lsphp*                 │   │ - Sites: /etc/userdatadomains        │
│ - UI: CLI + Report HTML/PDF   │   │ - Mail: Exim (/var/spool/exim)       │
└───────────────────────────────┘   │ - PHP: ea-php* (+ php-fpm) / alt-php │
                                    │ - UI: WHM AppConfig + Web Dashboard  │
                                    └──────────────────────────────────────┘
```

---

## 3. Matriks Penyesuaian Teknis (CyberPanel vs cPanel/WHM)

| Komponen | CyberPanel (Saat Ini) | cPanel / WHM (Ubuntu & RHEL, Tanpa/Dengan LSWS) |
| :--- | :--- | :--- |
| **OS & Package Manager** | Ubuntu / Debian (`apt`) | **Ubuntu LTS (`apt`)** atau AlmaLinux / Rocky / CloudLinux (`dnf` / `yum`) |
| **Discovery Website** | Database CyberPanel & `/home/*/public_html` | `/etc/userdatadomains`, `/var/cpanel/users/*` |
| **Web Server & Access Log** | `lshttpd`, `/home/*/logs/*.access_log` | **Apache EA4 (`httpd`/`apache2`, tanpa LiteSpeed)** atau `litespeed`/`nginx`; log di `/etc/apache2/logs/domlogs/*/*` |
| **Error & WAF Log** | `/usr/local/lsws/logs/error.log`, `auditmodsec.log` | `/etc/apache2/logs/error_log` (`/var/log/apache2/error.log`), `modsec_audit.log` |
| **PHP Binaries & INI** | `/usr/local/lsws/lsphp*/` | `/opt/cpanel/ea-php*/root/etc/php.ini`, `ea-php*-php-fpm`, `/opt/alt/php*/etc/php.ini` |
| **Mail Queue & Log** | Postfix (`/var/spool/postfix`), `/var/log/mail.log` | Exim (`exim -bpc`, `/var/spool/exim`), `/var/log/exim_mainlog`, `/var/log/maillog` |
| **Database** | MariaDB + `/etc/shsm/secrets/my.cnf` | MySQL/MariaDB + `/root/.my.cnf` atau `/etc/shsm/secrets/my.cnf` |
| **Firewall Umum** | CSF/LFD, UFW, ipset, iptables | CSF/LFD, **UFW (Ubuntu)**, Firewalld (RHEL), ipset, iptables |
| **Antarmuka Panel** | CLI & Email/PDF Report | WHM Plugin (`AppConfig` CGI) + opsional cPanel Jupiter User UI |

---

## 4. Rencana Implementasi Bertahap

### Fase 1: Platform & Panel Abstraction (Backend Collectors)
**Tujuan:** Membuat SHSM berjalan penuh secara CLI & daemon di server AlmaLinux/Rocky/CloudLinux + cPanel tanpa merusak CyberPanel.

1. **Modul Deteksi Platform (`src/shsm/core/platform.py`)**
   - `detect_panel(ctx) -> "cpanel" | "cyberpanel" | "generic"` (mengecek `/usr/local/cpanel/version` dan `/usr/local/CyberCP`).
   - `detect_os_family() -> "debian" | "rhel"` (membaca `/etc/os-release` — sehingga cPanel di **Ubuntu** tetap memakai `apt`, sedangkan cPanel di AlmaLinux/Rocky memakai `dnf`).
   - `detect_web_server(ctx) -> "openlitespeed" | "litespeed" | "apache" | "nginx"` (jika cPanel tidak memakai LiteSpeed, otomatis memilih `apache` / `httpd` dan menonaktifkan check khusus OLS agar tidak mengurangi skor).
   - Opsi override di `config.yaml`: `system.panel: auto | cpanel | cyberpanel | generic` dan `system.webserver: auto | openlitespeed | litespeed | apache`.

2. **Website & WordPress Discovery (`src/shsm/collectors/websites.py`, `src/shsm/security/wordpress.py`)**
   - Menambahkan parser `/etc/userdatadomains` (format: `domain.com: user==group==type==maindomain==docroot==ip==...`) untuk memetakan domain, docroot, dan Linux owner secara akurat di cPanel.
   - Tetap menjaga prioritas CyberPanel & fallback `/home/*/public_html` seperti saat ini.

3. **Web Server & Log Parser (`src/shsm/collectors/openlitespeed.py` + `webserver.py`)**
   - Mendukung penuh **Apache cPanel tanpa LiteSpeed** (`apache2` / `httpd` + `ea-php*-php-fpm`):
     - `services.roles`: auto-detect unit `httpd.service` / `apache2.service` dan menandai role `openlitespeed` sebagai `NOT_APPLICABLE` bila tidak terpasang (skor tetap 100% akurat).
     - `security.ols_ddos` otomatis berstatus `NOT_APPLICABLE` jika LiteSpeed tidak dipakai (tidak memicu penalti/alert palsu).
     - `watch.py` emergency circuit breaker: mengecek apakah proses `lsphp` ada; pada server Apache/PHP-FPM tanpa LiteSpeed, gunakan reload/restart `php-fpm` atau skip `killall -9 lsphp`.
   - Menambahkan glob default log cPanel pada `discover_active_access_logs()`:
     - `/etc/apache2/logs/domlogs/*/*` (memfilter file non-`-bytes_log`, mendukung format combined Apache/cPanel).
   - Memastikan `watch.py` (`block-scanners`, `xmlrpc` auto-ban, L7 burst) bisa memantau log aktif Apache cPanel secara real-time.

4. **Mail Queue & Exim Abuse Detector (`src/shsm/collectors/mail_queue.py`)**
   - Jika MTA yang aktif adalah **Exim** (standar cPanel):
     - Cek jumlah antrean lewat `exim -bpc` (atau direktori `/var/spool/exim/input`).
     - Cek top sender di antrean lewat `exim -bp` / `exiqgrep`.
     - Tambahkan parser `/var/log/exim_mainlog` di `parse_mail_auth_and_relay_lines()` untuk mendeteksi:
       - Brute-force SMTP AUTH (`authenticator failed for ... [IP]`).
       - Outbound blasting dari akun terkompromi (`A=dovecot_login:user@domain.com` / `A=dovecot_plain:...`).

5. **PHP Security Audit & OS Patch Audit (`src/shsm/security/php_audit.py`, `src/shsm/security/vulnerability.py`)**
   - Memindai `/opt/cpanel/ea-php*/root/etc/php.ini` dan `/opt/alt/php*/etc/php.ini`.
   - Menambahkan pengecekan update keamanan RHEL via `dnf check-update --security -q` (atau `yum`) ketika `os_family == "rhel"`.

---

### Fase 2: Backend API & Web UI Dashboard (WHM & Opsional Standalone)
**Tujuan:** Menyediakan tampilan grafis di WHM yang setara dengan kebutuhan operasional harian (mirip dashboard Imunify/CSF).

1. **Lapisan Service Data (`src/shsm/web/api.py`)**
   - Menggunakan fungsi internal Python SHSM (atau memanggil output terstruktur SQLite + modul `blocked`, `findings`, `websites`, `mail_queue`, `rbl`) tanpa duplikasi logika.
   - Endpoint/aksi utama:
     - `GET /overview`: Health & Security Score, CPU/RAM/Disk, status service (`httpd`/`lsws`, `mariadb`, `exim`/`postfix`, `csf`/`lfd`, `shsm-watch`), statistik serangan 24 jam.
     - `GET /firewall/blocked`, `POST /firewall/ban`, `POST /firewall/unban`, `POST /firewall/whitelist`: Kelola blokir IP terpusat + lihat status `shsm-watch`.
     - `GET /findings`, `POST /findings/resolve`: Lihat dan selesaikan temuan keamanan/kesehatan.
     - `GET /websites`, `GET /wordpress`, `POST /scan/trigger`: Status HTTP/SSL domain, audit WordPress, RBL status, dan antrean email.
     - `GET /settings`, `POST /settings`: Edit aman parameter utama `/etc/shsm/config.yaml` (threshold DDoS/XML-RPC/SMTP, whitelist IP, email alert).

2. **Frontend UI Ringan (`src/shsm/web/static/` & `templates/`)**
   - UI responsif ringan (HTML/CSS/JS tanpa build-step rumit) yang di-render langsung oleh CGI / backend lokal agar instalasi di server produksi cepat dan minim dependensi.

---

### Fase 3: Integrasi Plugin Resmi WHM & cPanel (`integrations/cpanel/`)
**Tujuan:** Membuat SHSM muncul di menu **WHM -> Plugins** (dan opsional di cPanel User tema **Jupiter**).

1. **WHM Plugin (`AppConfig`)**
   - File konfigurasi `integrations/cpanel/whm/shsm.conf`:
     - `name=shsm`
     - `service=whostmgr`
     - `user=root`
     - `url=/cgi/shsm/index.cgi`
     - `acls=root`
     - `displayname=SHSM Security & Health`
     - `icon=shsm.png`
   - Entrypoint CGI: `/usr/local/cpanel/whostmgr/docroot/cgi/shsm/index.cgi` yang memvalidasi lingkungan sesi WHM (`REMOTE_USER` / token WHM `cpsess`) sebelum meneruskan request ke backend Python SHSM.
   - Registrasi otomatis via `/usr/local/cpanel/bin/register_appconfig`.

2. **Keamanan Sesi & CSRF**
   - Menolak eksekusi jika tidak berasal dari proses autentikasi `cpsrvd` WHM.
   - Menggunakan token CSRF internal atau header validasi sesi WHM pada seluruh aksi tulis (`ban`, `unban`, `resolve`, `save config`).

3. *(Opsional Fase 3b)* **cPanel User Plugin (Tema Jupiter)**
   - Paket `install.json` + `/usr/local/cpanel/scripts/install_plugin` untuk menampilkan halaman **read-only** kepada pemilik akun cPanel (hanya menampilkan status domain, SSL, dan temuan malware/WordPress milik `$REMOTE_USER` tersebut, tanpa akses ke data server global atau akun lain).

---

### Fase 4: Installer, Upgrade, & Uninstaller Lintas Platform
**Tujuan:** Memudahkan instalasi satu perintah baik di server CyberPanel maupun cPanel.

1. **Installer cPanel (`scripts/install_cpanel.sh`) & Penyatuan Core (`scripts/install.sh`)**
   - Mendeteksi OS secara independen (`apt` untuk **cPanel Ubuntu** vs `dnf` untuk **cPanel AlmaLinux/Rocky/CloudLinux**) dan memasang dependensi (`python3`, `ipset`, `clamav`, `wp-cli`, dll).
   - Membuat user sistem `shsm` dan menambahkan ke grup baca log sesuai OS/stack (mis. `adm`, `Debian-exim` / `mail` di cPanel Ubuntu, atau grup terkait di RHEL).
   - Memasang `/etc/sudoers.d/shsm` yang kompatibel dengan cPanel Ubuntu maupun RHEL (mencakup `/usr/sbin/exim`, `/usr/sbin/csf`, `/usr/sbin/ufw`, `/usr/bin/apt-get` / `/usr/bin/dnf`, `systemctl` untuk `httpd`/`apache2`/`php-fpm`).
   - Memasang unit `systemd` (`shsm-watch.service`, `shsm-*.timer`).
   - Jika `/usr/local/cpanel` ada, menyalin CGI & ikon lalu menjalankan `/usr/local/cpanel/bin/register_appconfig`.
2. **Uninstaller cPanel (`scripts/uninstall_cpanel.sh`)**
   - Menjalankan `/usr/local/cpanel/bin/unregister_appconfig shsm`, menghapus CGI/ikon WHM, serta menonaktifkan service `shsm-*` dengan rapi.
3. **Menjaga `scripts/upgrade.sh` Tetap Kompatibel**
   - `upgrade.sh` mendeteksi apakah WHM plugin terpasang; jika ya, ikut memperbarui file CGI/Web UI selain menyinkronkan `/opt/shsm` dan `systemd`.

---

## 5. Rencana Verifikasi & Pengujian

1. **Unit & Integration Tests (Lokal / CI):**
   - Test `detect_panel()` & `detect_os_family()` untuk skenario `cpanel`, `cyberpanel`, dan `generic`.
   - Test parsing `/etc/userdatadomains`, Apache `domlogs`, `exim -bpc`, dan `/var/log/exim_mainlog`.
   - Test endpoint Web API (validasi input IP/domain, penolakan akses non-root/unauthorized).
   - **Regression Check Wajib**: Seluruh test suite CyberPanel yang ada (`pytest`, `ruff`, `mypy`) harus tetap 100% lulus.
2. **Uji Lapangan (Staging VM):**
   - Uji instalasi & operasi normal di **CyberPanel (Ubuntu 22.04/24.04)**.
   - Uji instalasi, tampilan WHM Plugin (`AppConfig`), auto-ban `shsm-watch`, Exim monitoring, dan uninstall bersih di **cPanel/WHM (AlmaLinux 8/9)**.

---

## 6. Urutan Eksekusi yang Direkomendasikan

1. **Tahap 1**: `platform.py` + `websites.py` (`/etc/userdatadomains`) + `mail_queue.py` (`Exim`) + `php_audit.py` (`ea-php`) + `vulnerability.py` (`dnf`).
2. **Tahap 2**: `scripts/install_cpanel.sh` + sudoers RHEL/cPanel agar CLI & `shsm-watch` langsung bisa jalan di cPanel.
3. **Tahap 3**: Backend Web API + UI WHM + `AppConfig` (`register_appconfig`).
4. **Tahap 4**: *(Opsional)* cPanel User Plugin (tema Jupiter) + dokumentasi `docs/CPANEL_INSTALLATION.md`.
