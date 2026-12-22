# VeraCrypt for ZimaOS 2.5

Mount your VeraCrypt volumes on ZimaOS and access them from the Files app.

A Docker container with the VeraCrypt console and a web page to create, mount, unmount, rename and delete encrypted volume files and change their passwords (amd64).

## What's new in 2.5

**Quicker sign-in**
- A new **Remember username** switch in Settings fills in your username, so you only type your password.
- It is off by default and applies only to the browser where you turn it on.

## What's new in 2.4

**Neater buttons**
- The Manage volumes buttons are smaller, with each label on one line.
- They now read Create volume, Change password, Rename volume and Delete volume.
- Delete volume is red, like Unmount.

**Settings**
- Removed the extra gap above Support.

## What's new in 2.3

**Tidier Manage volumes**
- Four buttons at the top: Create, Change password, Rename and Delete.
- Only the section you pick is shown, starting with Create.

**Rename volumes**
- Rename a volume from Manage volumes, keeping its file extension.
- Mounted volumes are protected, and existing files are never overwritten.

## What's new in 2.2

**Confirmation popups**
- Creating a volume or changing a password now asks you to confirm first.
- A popup tells you when the job has finished, and whether it worked.

## What's new in 2.1

**Manage volumes**
- A new hard drive button sits beside Settings.
- Create, change password and delete now live together in one window, keeping the main page clean.

## What's new in 2.0

- Create new volumes (exFAT, ext4, NTFS or FAT).
- Change a volume's password and PIM.
- Delete volumes, after typing the file name and confirming.
- The PIM is now hidden like a password, without number arrows.
- Eye buttons show or hide passwords and PIMs, including on the sign-in screen.
- Warnings, file lists and dropdowns use popups in the app's own theme.

## Screenshots

Mounting a volume:

![VeraCrypt Manager with one volume mounted](screenshots/veracrypt.png)

The mounted volume in ZimaOS Files:

![The mounted volume in the ZimaOS Files app](screenshots/files.png)

## Add on ZimaOS

1. On the dashboard, click **+** and choose **Install a customized app**.
2. Click **Import** (top right), open the **Docker Compose** tab, paste the file below and click **Submit**.
3. Set `UI_USERNAME` and `UI_PASSWORD`, then click **Install**.
4. Put your volume files in `/DATA/vera-vaults`, then open the app from the dashboard.

```yaml
services:
  veracrypt:
    image: ghcr.io/billyj80/veracrypt:latest
    container_name: veracrypt
    privileged: true
    init: true
    stop_grace_period: 60s
    restart: unless-stopped
    ports:
      - "8197:8097"
    environment:
      UI_USERNAME: "admin"       # set your own
      UI_PASSWORD: "change-me"   # set your own
      VC_EXTRA: ""               # e.g. -m=nokernelcrypto
      ALLOW_HTTP: "false"        # "true" overrides Block HTTP if locked out
    volumes:
      - /DATA/AppData/veracrypt/data:/data
      - /dev:/dev
      - /DATA/vera-vaults:/vaults
      - /DATA/vera-drives:/mnt/vc:rshared
x-casaos:
  hostname: ""
  icon: https://raw.githubusercontent.com/billyj80/veracrypt/refs/heads/main/icon.svg
  id: veracrypt.docker
  index: /
  main: veracrypt
  port_map: "8197"
  scheme: http
  title:
    custom: Veracrypt
```

Installed this way, settings are stored in `/DATA/AppData/veracrypt/data`.

If mounted volumes don't appear in Files, ZimaOS may have dropped the `rshared` option. Install over SSH instead (below).

## Install over SSH

1. In `docker-compose.yml`, set `UI_USERNAME` and `UI_PASSWORD`. It will not start while the password is `change-me`.
2. Over SSH, from this folder:

       sudo mkdir -p /DATA/vera-vaults /DATA/vera-drives
       sudo docker compose pull && sudo docker compose up -d

3. Put your volume files in `/DATA/vera-vaults`.
4. Open `http://<nas-ip>:8197` and sign in.

Mounted volumes appear in Files under `vera-drives/`.

## Managing volumes

Click the hard drive button next to Settings to open **Manage volumes**. Pick **Create volume**, **Change password**, **Rename volume** or **Delete volume** at the top.

- **Create volume**: enter a file name, size, file system and password. Volumes use AES with SHA-512 and are saved in `/DATA/vera-vaults`.
- **Change password**: unmount the volume first and keep a backup copy of the file. Choose the current hash algorithm if you know it, because automatic detection can take many minutes.
- **Rename volume**: unmount the volume first. The file extension is kept.
- **Delete volume**: permanent. The volume must be unmounted.

Passwords under 20 characters need a PIM of 485 or more, or an empty PIM.

Creating a volume and changing a password run in the background, one at a time. Do not restart the container until they finish.

## Settings

- **Remember username**: fills in your username on the sign-in screen. It is saved in that browser only, so turn it on on each device you use. The password is never saved by this switch.
- **Block HTTP**: allows HTTPS only. Put the app behind HTTPS first (for example Tailscale Serve), then turn it on from the HTTPS address. Locked out? Set `ALLOW_HTTP` to `true` and run `sudo docker compose up -d`.
- **Two-factor authentication**: scan the QR code with an authenticator app and save the recovery codes.

With the SSH install, settings are stored in `./data`. Keep that folder when you update. If you lose your phone and recovery codes, delete `settings.json` from the data folder and restart the container (this resets both settings).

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
