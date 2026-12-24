# Butler County, PA — P25 Live Scanner

Dockerized P25 Phase II trunked radio scanner and web dashboard for **Butler County, PA (ICORRS Site 009 Simulcast)** using an **SDRplay RSPduo** (`Tuner 2 50 ohm`).

## Where Everything Lives
- **Web App URL**: `http://192.168.10.131:8095`
- **Docker Host (`docker-ubt` · `192.168.10.131`)**:
  - Project path: `/home/david/butler-p25-scanner`
  - Recordings & logs: `/home/david/butler-p25-scanner/data/recordings/` (persisted on host; auto-deleted after **7 days** via `RETENTION_DAYS=7`)
  - Containers (both `restart: unless-stopped`, `docker.service` enabled on boot):
    - `butler-p25-trunk-recorder` (`robotastic/trunk-recorder:latest`, `network_mode: host`)
    - `butler-p25-web` (FastAPI + WebSocket dashboard on port `8095`)
- **SDR Host (`pi3-sdr` · `192.168.1.147`)**:
  - Hardware: Raspberry Pi 3B+ with **SDRplay RSPduo** (serial `1905037632`, antenna on **`Tuner 2 50 ohm`**)
  - Services (both enabled on boot):
    - `sdrplay.service`
    - `soapy-sdr-server.service` (`SoapySDRServer --bind=0.0.0.0:55132`)

## RF & System Info
- **System**: ICORRS — P25 Phase II Simulcast (`WACN BEE00`, `SysID 152`, `RFSS 001 / Site 009`, `NAC 159`)
- **Active Control Channel**: `859.9625 MHz` (alternates: `858.9625`, `858.5625` MHz)
- **Window**: Center `859.000 MHz`, sample rate `2.16 MSPS` (`remote:format=CS16` to minimize Pi 3B+ USB/CPU load; covers `858.0125`, `858.5625`, `858.9625`, and `859.9625 MHz`), `qpsk` modulation, AGC enabled
- **Encryption**: Most Butler County police talkgroups (e.g., `1751`) use **AES-256** (`algid: 0x84`) and appear as metadata only with the detected algorithm & key ID. County **Fire & EMS** talkgroups (`1801`–`1804`, `1851`–`1854`) are unencrypted and recorded as `.m4a` + `.wav` + `.json`.

## Useful Commands
Run on **`docker-ubt` (`192.168.10.131`)**:
```bash
cd /home/david/butler-p25-scanner
docker compose up -d --build
docker compose logs -f trunk-recorder
docker compose down
```

If `SoapyRemote::find()` ever times out on `pi3-sdr` (`192.168.1.147`):
```bash
sudo systemctl stop soapy-sdr-server.service
sudo systemctl restart sdrplay.service
sleep 1
sudo systemctl start soapy-sdr-server.service
```
*(Or power-cycle `pi3-sdr`; both services and the Docker stack recover automatically.)*

## Notes
- The local copy on `ml-ubuntu` (`/home/david/butler-p25-scanner`) is stopped and kept as a backup/reference; only **one** host should run `trunk-recorder` against the RSPduo at a time.
- **Configuration files**:
  - `config/config.json`: Control channels, center frequency, sample rate, antenna (`Tuner 2 50 ohm`), AGC, and `remote:prot=tcp` SoapyRemote device string.
  - `config/talkgroups.csv`: Talkgroup labels and categories (`Fire`, `EMS`, `Law`).
