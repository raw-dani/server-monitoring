# Panduan Konfigurasi Proxy Cloudflare, Real-IP, & Cloudflare WAF untuk SHSM

Panduan ini menjelaskan cara mengamankan domain yang memakai **Cloudflare Proxy (ikon awan oranye)** pada server **OpenLiteSpeed (CyberPanel)** maupun **Apache (cPanel)**, sekaligus mengintegrasikan auto-ban **SHSM** ke **Cloudflare WAF**.

---

## 1. Alur Perlindungan

```
[ Pengunjung / Bot ]
         │
         ▼
[ Cloudflare Edge WAF ]  ──► Rule Blokir xmlrpc.php, /.env, Bad Bots, Rate Limit
         │                   (Ditolak di edge: 0% CPU & bandwidth VPS)
         ▼
[ VPS: CSF/ipset + Web Server ]
  - OpenLiteSpeed / Apache memulihkan IP asli pengunjung (CF-Connecting-IP)
  - shsm-watch membaca IP asli di access_log -> auto-ban ke Cloudflare WAF API
  - IP Edge Cloudflare selalu dilindungi (protect_cloudflare_ips: true)
```

---

## 2. Pengaturan Dasar di Dashboard Cloudflare

1. **DNS (`Proxied` vs `DNS Only`)**:
   - Record website (`@`, `www`, subdomain web): set **Proxied** (oranye).
   - Record email & FTP (`mail`, `smtp`, `imap`, `pop`, `ftp`): wajib **DNS Only** (abu-abu), karena Cloudflare tidak mem-proxy port SMTP/IMAP/FTP.
2. **SSL/TLS -> Overview**:
   - Gunakan mode **Full (strict)** apabila sertifikat SSL Let's Encrypt sudah terpasang di VPS. *(Hindari mode `Flexible` karena sering memicu redirect loop.)*
3. **Network**:
   - Pastikan **HTTP/3 (with QUIC)** sesuai kebutuhan; jika ada klien tertentu mengalami `ERR_CONNECTION_TIMED_OUT` pada jaringan UDP terbatas, HTTP/2 TCP tetap menjadi fallback utama.

---

## 3. Memulihkan IP Asli Pengunjung (*Real Visitor IP*) di Web Server

Tanpa langkah ini, `access_log` di VPS hanya mencatat IP proxy Cloudflare sehingga SHSM tidak melihat IP asli penyerang.

### A. OpenLiteSpeed (CyberPanel)
1. Login ke **OpenLiteSpeed WebAdmin** (`https://<IP_VPS>:7080`).
2. Masuk ke **Server Configuration -> General -> General Settings**:
   - Ubah **Use Client IP in Header** menjadi **`Trusted IP Only`**.
3. Masuk ke **Server Configuration -> Security -> Access Control -> Allowed List**, lalu tambahkan seluruh CIDR resmi Cloudflare dengan akhiran **`T`** (*Trusted*):
   ```text
   ALL, 173.245.48.0/20T, 103.21.244.0/22T, 103.22.200.0/22T, 103.31.4.0/22T, 141.101.64.0/18T, 108.162.192.0/18T, 190.93.240.0/20T, 188.114.96.0/20T, 197.234.240.0/22T, 198.41.128.0/17T, 162.158.0.0/15T, 104.16.0.0/13T, 104.24.0.0/14T, 172.64.0.0/13T, 131.0.72.0/22T
   ```
4. Lakukan **Graceful Restart** (`systemctl reload lsws`).

### B. Apache (cPanel / Ubuntu / AlmaLinux)
Pastikan modul `mod_remoteip` aktif (`ea-apache24-mod_remoteip`), lalu tambahkan konfigurasi di include global Apache:
```apache
RemoteIPHeader CF-Connecting-IP
RemoteIPTrustedProxy 173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22
RemoteIPTrustedProxy 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20
RemoteIPTrustedProxy 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13
RemoteIPTrustedProxy 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
```
Lalu restart Apache (`systemctl reload httpd` atau `apache2`).

---

## 4. Rekomendasi Rules Cloudflare WAF (Security -> WAF)

### 1. Buka Menu Security WAF di Cloudflare
- Pastikan **Proxy (ikon awan oranye)** sudah aktif pada DNS domain target.
- Login ke dashboard Cloudflare, pilih domain yang ingin diamankan, lalu buka menu di sidebar kiri: **Security -> WAF**.

### 2. Buat 4 Custom Rules (Blokir `xmlrpc`, Login, File Sensitif & Bot)
Pada tab **Custom rules**, klik tombol **Create rule**. Karena paket Free memiliki batas maksimal 5 Custom Rules, buat keempatnya satu per satu dengan mengklik **Edit expression** (mode teks) agar lebih cepat daripada memakai Rule Builder:

1. **Rule 1 — Blokir `xmlrpc.php` (termasuk `//xmlrpc.php`)**:
   - **Rule name**: `Block xmlrpc`
   - **Expression**:
     ```text
     (http.request.uri.path contains "xmlrpc.php")
     ```
   - **Action**: `Block`

2. **Rule 2 — Challenge Login WordPress**:
   - **Rule name**: `Challenge WP Login`
   - **Expression**:
     ```text
     (http.request.uri.path contains "/wp-login.php" or http.request.uri.path contains "/wp-admin/install.php")
     ```
     *(Ganti `/wp-login.php` jika memakai plugin custom login URL, atau tetap pasang untuk menantang bot yang memukul `/wp-login.php`.)*
   - **Action**: `Managed Challenge`

3. **Rule 3 — Blokir Scanner File Sensitif**:
   - **Rule name**: `Block Sensitive Files`
   - **Expression**:
     ```text
     (http.request.uri.path contains "/.env" or http.request.uri.path contains "/.git" or http.request.uri.path contains "wlwmanifest.xml")
     ```
   - **Action**: `Block`

4. **Rule 4 — Blokir Bot Scraper & AI**:
   - **Rule name**: `Block Heavy Bots`
   - **Expression**:
     ```text
     (http.user_agent contains "Bytespider" or http.user_agent contains "PetalBot" or http.user_agent contains "RiverBot" or http.user_agent contains "KeenableBot" or http.user_agent contains "MJ12bot" or http.user_agent contains "DotBot")
     ```
   - **Action**: `Block`

Klik **Deploy** setiap selesai membuat satu rule.

> **Tips Hemat Kuota 5 Custom Rules (Gabungan Rule 1 + 3 + 4 menjadi 1 Rule `Block`)**:  
> Karena Rule 1, 3, dan 4 sama-sama memakai Action `Block`, ketiganya bisa digabung menjadi 1 Custom Rule (`Block XMLRPC, Scanners & Heavy Bots`) dengan expression berikut:
> ```text
> (http.request.uri.path contains "xmlrpc.php") or (http.request.uri.path contains "/.env") or (http.request.uri.path contains "/.git") or (http.request.uri.path contains "wlwmanifest.xml") or (http.user_agent contains "Bytespider") or (http.user_agent contains "PetalBot") or (http.user_agent contains "RiverBot") or (http.user_agent contains "KeenableBot") or (http.user_agent contains "MJ12bot") or (http.user_agent contains "DotBot")
> ```
>
> **Deploy Otomatis ke Banyak Domain Sekaligus (Script SHSM)**:  
> Jika ada banyak domain di akun Cloudflare (paket Free/Pro), Anda bisa menyalin Rule gabungan + Challenge WP Login (dan opsional Rate Limit) ke seluruh domain sekaligus menggunakan [`sync_cloudflare_waf.py`](../scripts/sync_cloudflare_waf.py) dengan API Token (`Zone -> Zone WAF -> Edit`, `All zones`):
> ```bash
> # Simulasi dulu tanpa mengubah rule di Cloudflare
> /opt/shsm/venv/bin/python3 /opt/shsm-src/scripts/sync_cloudflare_waf.py --token "<CF_WAF_TOKEN>" --dry-run
>
> # Terapkan ke seluruh domain aktif (+ Rate Limit rule)
> /opt/shsm/venv/bin/python3 /opt/shsm-src/scripts/sync_cloudflare_waf.py --token "<CF_WAF_TOKEN>" --include-ratelimit
> ```

### 3. Buat Rate Limiting Rule (Aturan ke-5)
Paket Free mendapatkan 1 aturan Rate Limiting dengan periode hitung 10 detik. Masih di dalam halaman **Security -> WAF**, pindah ke tab **Rate limiting rules** lalu klik **Create rule**:

- **Rule name**: `Rate Limit WP Login & Ajax`
- **When incoming requests match**: Klik **Edit expression** dan masukkan:
  ```text
  (http.request.uri.path contains "/wp-login.php") or (http.request.uri.path contains "/wp-admin/admin-ajax.php" and http.request.method eq "POST")
  ```
- **With the same**: Pilih **`IP`** *(pastikan hanya berdasarkan IP agar tidak memblokir pengguna lain)*.
- **When rate exceeds**: Isi `Requests = 15`, `Period = 10 seconds`.
- **Then take action**: Pilih **`Managed Challenge`** *(lebih aman untuk `admin-ajax.php` dibanding `Block` agar editor/plugin WordPress tidak terputus total saat menyimpan postingan secara cepat)* dan atur `Duration = 10 seconds` *(maksimal di paket Free)*.
- Klik **Deploy**.

### 4. Verifikasi & Pantau Log di Security Events
Buka menu **Security -> Events** untuk memastikan aturan bekerja dengan baik dan tidak menimbulkan *false positive*:
- **Uji cepat**: Coba akses `https://domainanda.com/xmlrpc.php` atau `https://domainanda.com/.env` dari browser. Jika berhasil, akan langsung muncul halaman blokir dari Cloudflare (*Error 1020 / Sorry, you have been blocked*) tanpa membebani log VPS Anda.
- **Pantau `admin-ajax.php`**: Cek aktivitas Rate Limiting selama 1–2 hari pertama. Jika admin website sering terkena *Managed Challenge* saat mengedit halaman menggunakan *page builder* (seperti Elementor/Divi), pisahkan `admin-ajax.php` dari ekspresi Rate Limiting atau naikkan batas request-nya.

---

## 5. Integrasi Auto-Ban SHSM ke Cloudflare WAF

Agar IP penyerang yang lolos ke log web server otomatis didorong oleh `shsm-watch` ke **Cloudflare IP Access Rules**:

1. **Buat API Token di Cloudflare**:
   - Buka **My Profile -> API Tokens -> Create Token -> Custom Token**.
   - **Opsi A — Global untuk SEMUA Domain di 1 Akun Cloudflare (Disarankan jika banyak domain)**:
     - **Permissions**: `Account` -> `Account Firewall Access Rules` -> `Edit`
     - **Account Resources**: `Include` -> pilih akun Cloudflare Anda.
   - **Opsi B — Per-Zone / Multi-Zone (Beberapa Zone ID spesifik)**:
     - **Permissions**: `Zone` -> `Firewall Services` -> `Edit`
     - **Zone Resources**: `Include` -> `All zones` *(atau pilih zone tertentu)*.
   - Salin token yang dihasilkan.

2. **Simpan Token dengan Izin Aman di VPS**:
   ```bash
   echo "<API_TOKEN_CLOUDFLARE>" | sudo tee /etc/shsm/secrets/cloudflare_token > /dev/null
   sudo chown root:shsm /etc/shsm/secrets/cloudflare_token
   sudo chmod 0640 /etc/shsm/secrets/cloudflare_token
   ```

3. **Aktifkan di `/etc/shsm/config.yaml`**:
   - **Untuk Global 1 Akun (semua domain otomatis ikut terproteksi)**:
     ```yaml
     security:
       protect_cloudflare_ips: true
       cloudflare_enabled: true
       cloudflare_account_id: "<ACCOUNT_ID_DARI_URL_DASHBOARD_CLOUDFLARE>"
       cloudflare_token_file: /etc/shsm/secrets/cloudflare_token
     ```
   - **Atau Multi-Zone ID**:
     ```yaml
     security:
       protect_cloudflare_ips: true
       cloudflare_enabled: true
       cloudflare_zone_ids:
         - "<ZONE_ID_DOMAIN_1>"
         - "<ZONE_ID_DOMAIN_2>"
       cloudflare_token_file: /etc/shsm/secrets/cloudflare_token
     ```

4. **Validasi & Restart `shsm-watch`**:
   ```bash
   sudo -u shsm shsm config validate
   sudo systemctl restart shsm-watch
   ```

---

## 6. Proteksi Anti-Bypass IP Origin (Opsional)

Jika penyerang mengetahui IP asli VPS dan menembak langsung ke `http(s)://<IP_VPS>` tanpa melewati Cloudflare:
- SHSM & CSF/`ipset` tetap memblokir serangan langsung tersebut di firewall VPS.
- Bila **seluruh** domain di VPS Anda menggunakan Cloudflare Proxy, Anda bisa mengaktifkan **Authenticated Origin Pulls** di menu **SSL/TLS -> Origin Server** Cloudflare agar VPS menolak koneksi HTTPS yang tidak berasal dari edge Cloudflare. *(Jangan aktifkan secara global jika masih ada domain di server yang memakai DNS Only / tidak lewat Cloudflare.)*

---

## 7. Skenario Server Campuran (Sebagian Pakai Cloudflare, Sebagian Tidak)

Pada server hosting dengan banyak domain, sangat umum **sebagian domain memakai Cloudflare Proxy** dan **sebagian lainnya mengarah langsung ke IP VPS**. Konfigurasi ini **aman berjalan bersamaan** asalkan memperhatikan 4 poin berikut:

1. **Real-IP di Web Server tetap aman (`Trusted IP Only`)**:  
   Mode `Trusted IP Only` di OpenLiteSpeed (dan `RemoteIPTrustedProxy` di Apache) **hanya** mempercayai header `CF-Connecting-IP` jika koneksi berasal dari CIDR Cloudflare. Untuk domain non-Cloudflare yang terhubung langsung ke VPS, web server otomatis memakai IP asli pengunjung dan mengabaikan header palsu.
2. **Jangan blokir port 80/443 non-Cloudflare di firewall VPS**:  
   Jangan membatasi `TCP_IN` port `80`/`443` hanya untuk IP Cloudflare, dan jangan mengaktifkan *Authenticated Origin Pulls* secara global—karena domain yang tidak memakai Cloudflare akan langsung putus/timeout.
3. **Perlindungan SHSM tetap bekerja untuk keduanya**:
   - `protect_cloudflare_ips: true` memastikan IP edge Cloudflare tidak pernah terblokir di firewall lokal.
   - Serangan ke domain **non-Cloudflare** langsung di-`DROP` di level kernel (`CSF`/`ipset`/`iptables`).
4. **Penanganan multi-domain di Cloudflare**:  
   Gunakan **`security.cloudflare_account_id`** (global ke semua domain dalam 1 akun Cloudflare) atau daftar **`security.cloudflare_zone_ids`** di `/etc/shsm/config.yaml`, serta tetap pasang **Custom WAF Rules** (Bagian 4) langsung di dashboard Cloudflare masing-masing domain.

