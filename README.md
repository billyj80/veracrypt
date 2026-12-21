# VeraCrypt for ZimaOS

Mount your VeraCrypt volumes on ZimaOS and access them from the Files app.

A Docker container with the VeraCrypt console and a web page to mount and unmount encrypted volume files (amd64).

## Install

1. In `docker-compose.yml`, set `UI_USERNAME` and `UI_PASSWORD`. It will not start while the password is `change-me`.
2. Over SSH, from this folder:

       sudo mkdir -p /DATA/vera-vaults /DATA/vera-drives
       sudo docker compose pull && sudo docker compose up -d

3. Put your volume files in `/DATA/vera-vaults`.
4. Open `http://<nas-ip>:8197` and sign in.

Mounted volumes appear in Files under `vera-drives/`.

## Settings

- **Block HTTP**: allows HTTPS only. Put the app behind HTTPS first (for example Tailscale Serve), then turn it on from the HTTPS address. Locked out? Set `ALLOW_HTTP` to `true` and run `sudo docker compose up -d`.
- **Two-factor authentication**: scan the QR code with an authenticator app and save the recovery codes.

Settings are stored in `./data`. Keep that folder when you update. If you lose your phone and recovery codes, delete `data/settings.json` and restart the container (this resets both settings).

## Folders

| On ZimaOS | In the container | Holds |
|---|---|---|
| `/DATA/vera-vaults` | `/vaults` | Encrypted volume files |
| `/DATA/vera-drives` | `/mnt/vc` | Mounted (decrypted) volumes |

## Security

- The container is privileged, which gives it root-level access to your NAS.
- The app itself serves plain HTTP. Use it only on a trusted network or behind HTTPS, and never expose it to the internet.
- Anyone who can browse `vera-drives` can read mounted volumes. Unmount when you have finished.

## Limits

Volume files only: no whole drives or keyfiles.

## Problems

- "not a shared mount": check `findmnt -T /DATA/vera-drives -o TARGET,PROPAGATION`
- Loop device or mapper errors: set `VC_EXTRA` to `-m=nokernelcrypto` (slower)
- Logs: `sudo docker logs veracrypt`
