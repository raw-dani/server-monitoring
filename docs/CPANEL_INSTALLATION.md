# Panduan Instalasi Plugin SHSM untuk cPanel / WHM

SHSM mendukung instalasi sebagai **Plugin WHM** (menu **WHM -> Plugins -> SHSM Security & Health**) baik pada server **cPanel Ubuntu LTS (`apt` + Apache EA4 / Exim)** maupun **cPanel AlmaLinux / Rocky / CloudLinux (`dnf` + Apache EA4 / LiteSpeed + Exim)**, tanpa mengganggu kompatibilitas CyberPanel.

## 1. Prasyarat
- Akses `root` SSH pada server cPanel/WHM.
- Python 3.8+, `ipset`, dan `systemd` aktif.
- Firewall aktif (CSF/LFD, UFW pada Ubuntu, atau Firewalld/iptables).

## 2. Instalasi Plugin WHM
```bash
cd /opt
git clone <URL_REPO_SHSM> shsm-src
cd /opt/shsm-src
sudo bash scripts/install_cpanel.sh
```

Script di atas akan:
1. Memasang core SHSM di `/opt/shsm/venv` dan user sistem `shsm` (otomatis memakai `apt` di cPanel Ubuntu atau `dnf` di AlmaLinux/Rocky).
2. Menambahkan `shsm` ke grup baca log (`adm`, `Debian-exim`/`mail`) untuk membaca `/etc/apache2/logs/domlogs/*/*` dan `/var/log/exim_mainlog`.
3. Memasang `/usr/local/cpanel/whostmgr/docroot/cgi/shsm/index.cgi` dan mendaftarkannya ke WHM melalui `/usr/local/cpanel/bin/register_appconfig`.

## 3. Verifikasi Awal
```bash
sudo -u shsm shsm doctor
sudo -u shsm shsm websites discover
sudo -u shsm shsm collect mail
sudo -u shsm shsm watch --once --dry-run
```
Kemudian login ke **WHM -> Plugins -> SHSM Security & Health** (berjalan aman di balik sesi `cpsrvd` root WHM tanpa membuka port publik baru).

## 4. Uninstall Plugin WHM
```bash
sudo bash /opt/shsm-src/scripts/uninstall_cpanel.sh
```
