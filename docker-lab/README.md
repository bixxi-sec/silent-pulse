# Silent-Pulse Isolated Docker Lab (`docker-lab`)

Bu klasör, hiçbir trafiğin dış ağa çıkmadığı (`internal: true`) tamamen izole bir Docker test ağı ve **Suricata IDS** yapılandırması içerir.

## Çalıştırma (Docker Desktop açıkken)

```powershell
cd docker-lab
docker compose up -d
```

Suricata alarmlarını canlı izlemek için:

```powershell
Get-Content .\logs\fast.log -Wait
```

Laboratuvarı durdurup temizlemek için:

```powershell
docker compose down
```
