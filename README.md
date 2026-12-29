# Oxidized Panel

A login-protected web panel for [Oxidized](https://github.com/ytti/oxidized), the network config backup tool.
It runs next to Oxidized in Docker and adds what Oxidized lacks on its own: users and roles, a device list you can
filter and act on, history and diffs, search, running commands on many devices, notifications, pushing the history
to GitHub, and editing Oxidized's settings without touching YAML. LibreNMS can be the device source (optional).

It's built and tested mostly with MikroTik RouterOS, but nothing in it is vendor-specific except the restore
instructions (RouterOS, EdgeOS, EdgeSwitch, airOS, plus general steps) and the default file extensions, which you can change.

![Devices page](docs/screenshots/devices.png)

| | |
|---|---|
| ![What changed on a device](docs/screenshots/diff.png) | ![Config changes across all devices](docs/screenshots/changes.png) |
| What changed, version by version | Every change across all devices |
| ![Search every config](docs/screenshots/search.png) | ![A command job's results](docs/screenshots/job.png) |
| Search every config | Run commands on many devices, results grouped |
| ![Backup health and config checks](docs/screenshots/health.png) | ![Restore window on a device page](docs/screenshots/restore.png) |
| Backup health and config checks | Restore commands filled in for the device, or sent by the panel |
| ![A scheduled preset](docs/screenshots/schedule.png) | ![Devices on a phone](docs/screenshots/phone.png) |
| Presets on a schedule: hourly, daily, chosen days or monthly | Works on a phone |

A dark theme follows your system setting, or pick light or dark yourself ([screenshot](docs/screenshots/devices-dark.png)). The screenshots use made-up
devices and documentation addresses.

## Features

**Backups and history**
* Every device's status at a glance: last backup, result and time; filter, sort and search the list
* Back up one device, the selected ones, all of them, or only the failed ones, right now
* Full version history per device (Oxidized + git, every version kept): view, download or diff any two versions
* Every config change across all devices on one page, each linked to its diff
* Search the latest config of every device for text or a regular expression
* Compare the configs of two different devices side by side
* Step-by-step instructions for restoring a saved config to a device (RouterOS, EdgeOS and UFiber OLT,
  EdgeSwitch, airOS, and general steps for any other model), filled in with the device's address and file
* RouterOS: the panel can send any saved version back to the router itself (upload only, dry run, import, or a
  full reset and restore), with the command account
* RouterOS binary backups (`.backup`, which also hold users, passwords and keys): download one from a device's
  page, make them for the selected devices as a zip, or schedule them (hourly to monthly) with the newest few of
  each device kept, encrypted. **Not pushed to git or GitHub:** they stay only in the panel's data folder
  (`panel-data/binary-backups/`), so back that folder up yourself if you want copies elsewhere
* Backup health: a warning when a device has had no good backup for too long
* Config checks: rules each device's config must (or must not) contain, by model, group or tag, with the devices
  that fail them

**Devices and credentials**
* Devices from LibreNMS, added in the panel (one at a time with a connection test, or by CSV import), or from
  Oxidized's own source (CSV, SQL, HTTP)
* Filter what gets backed up: by LibreNMS device group, OS/model or device; assign groups and tags by rule
* Backup login as a default, per model, per group or per device, plus SSH port, enable password, jump host and
  older SSH algorithms for legacy gear; edit any entry in place
* Hardware inventory from LibreNMS (model, OS version, serial, location, uptime), with CSV download

**Running commands**
* Run commands over SSH on many devices at once, with output per device
* Saved command presets, parallel runs, stop at the first error, and a backup afterwards
* Scheduled presets: every few hours, daily, on chosen weekdays or monthly, on the devices with a given tag, group
  or model
* A separate write-capable command account, so the backup login can stay read-only
* Job history: who ran what, on which devices, and every device's output

**Notifications and offsite copies**
* Email, Telegram, chat webhook and Uptime Kuma alerts when a backup fails, works again, goes stale, a config
  changes (with the diff, in email and Telegram) or fails a config check, and when a scheduled run has errors; each
  message can link to the device or job, and a sample of each kind can be sent from the Notifications page
* Push the whole history to a private GitHub, GitLab or Gitea repository, with file extensions per model (`.rsc`
  for RouterOS, and so on) so configs are highlighted

**Running Oxidized**
* Edit Oxidized's settings without touching YAML: interval, threads, timeouts, retries, connection methods, hiding
  secrets, SSH login options; or edit the raw config, checked before saving, with passwords hidden on screen
* Oxidized's own web pages, behind the panel's login
* Container status, restart, logs, crash reports, and restore an earlier Oxidized config
* On a new install the panel writes Oxidized's config itself and walks you through adding the first device
* Shows admins when a new panel release is out, with the steps to update

**Users and security**
* Users with three roles: viewer, operator and admin
* Two-factor sign-in with an authenticator app, with one-time recovery codes; optional, or required for admins or
  for everyone
* Audit log of every login and every change made through the panel
* Optional HTTPS with Caddy; passwords hashed with scrypt; device SSH keys checked after first use

**Not included**
* Scheduled command runs: run them by hand (or call the panel from cron)
* A different backup schedule per device: Oxidized uses one interval for all
* Config compliance rules across the network: use Search for spot checks
* A REST API of the panel's own (Oxidized's API is reachable on Docker's network)
* More than one server: the panel and Oxidized run together on one machine

## Pages and roles

| Page | Who | What it does |
|---|---|---|
| **Devices** | all | Status of every device, filter by status or text, tick devices to back up now or run a command on them; back up all or only the failed ones; reload the node list |
| **Device** | all | Current config, version history, view, download or diff any versions; **device-specific settings** (admin): own name, login, SSH port, enable secret, jump host, model or group |
| **Changes** | all | Every config change across all devices, newest first, each linked to its diff |
| **Search** | all | Find text (or a regex) across the latest config of every device |
| **Compare** | all | Diff the latest configs of two different devices (e.g. two towers) |
| **Inventory** | all | Hardware, OS version, serial, location and uptime of every LibreNMS device, CSV download |
| **Run commands** | operator+ | Run commands over SSH on many devices at once, with presets, parallel runs, stop at first error and back up afterwards (see below) |
| **Job history** | all | Every command run: who, what, on which devices, and each device's output; download it as text |
| **Source & filters** | admin | Choose what gets backed up: only certain LibreNMS device groups, never certain OS/models or devices; assign groups by rule (e.g. CRS hardware → `switches`); **add devices that aren't in LibreNMS**. Live preview |
| **Credentials** | admin | Backup account (Oxidized) and the separate write-capable **command account**, each as default, per model and per group |
| **Notifications** | admin | Email, Telegram, chat webhook and Uptime Kuma when a backup starts failing, works again, or a config changes (optionally with the diff) |
| **GitHub** | admin | Push the history to GitHub/GitLab/Gitea: by the panel (with file extensions) or by Oxidized's own hook |
| **Oxidized web** | operator+ | Oxidized's own web pages, served by the panel behind its login |
| **Help** | all | How to restore a saved config to a device (RouterOS, EdgeOS, EdgeSwitch, airOS, others) |
| **Settings** | admin | Interval, threads, timeout, retries, hide secrets, strict SSH, connection methods (SSH, telnet…), session logging, debug |
| **Raw config** | admin | Edit the Oxidized config file directly (checked as YAML before saving) |
| **Service** | admin | Container state, restart, logs, crash report, repository stats, restore an earlier config |
| **Users / Audit log** | admin | Users with roles; every login and change made through the panel |

Every config change is copied to `panel-data/config-backups/` first (the last 20 are kept).

## With or without LibreNMS

LibreNMS is optional. There are three ways to run:

* **Oxidized keeps its own source** (a `router.db` CSV file, SQL, another HTTP source): leave the panel's device
  source alone. Everything works except Inventory and the LibreNMS-only rules.
* **Devices added in the panel**: on the **Extra devices** page, add them one at a time with **Add device** (it can
  test the login first) or many at once with **Import CSV**. If Oxidized still uses another source, click **Point
  Oxidized at this panel** on Source & filters ("Go back to the previous source" switches back). Tag and group rules
  work on the name, model and IP.
* **LibreNMS**: the panel fetches LibreNMS's device list, filters it by your rules and serves it to Oxidized; extra
  devices are added on top.

LibreNMS adds: the Inventory page, display names and sysName, LibreNMS device groups as filters or tags, and rules
on hardware and location.

## How the filtering works

Oxidized can't filter its node list itself, so the panel sits between LibreNMS and Oxidized:

```
LibreNMS /api/v0/oxidized  →  panel (/source/nodes.json, your rules)  →  Oxidized
```

"Point Oxidized at this panel" on the Source page rewrites Oxidized's `source:` section and restarts it. The
previous source is saved, and a button switches back. If LibreNMS is unreachable, the panel serves the last good
list, so Oxidized never gets an empty one.

## Install

These steps start from a fresh Debian 12/13 or Ubuntu 22.04/24.04 server (a VM, or an LXC container with
**nesting** turned on). You don't need Oxidized installed: the compose file runs the official `oxidized/oxidized`
image next to the panel. Run the commands as a normal user that can use `sudo`.

> Logged in as root on a minimal Debian, where `sudo` isn't installed? Run `apt update && apt install -y sudo`
> first. The steps then work as written.

**1. Install git and Docker** (skip if `docker compose version` already works):

```bash
sudo apt update && sudo apt install -y git curl
curl -fsSL https://get.docker.com | sudo sh
```

**2. Download the panel** (the newest release) into `/opt/oxidized-panel`:

```bash
sudo git clone https://github.com/DJFraz/oxidized-panel.git /opt/oxidized-panel
sudo chown -R "$USER": /opt/oxidized-panel
cd /opt/oxidized-panel
git checkout -q "$(git tag -l 'v*' --sort=-v:refname | head -n1)"
```

The `chown` makes the folder yours, so git works without `sudo` (otherwise it stops with "detected dubious
ownership").

**3. Make your settings files:**

```bash
cp docker-compose.example.yml docker-compose.yml
cp .env.example .env && chmod 600 .env
nano .env
```

In `.env`, set `PANEL_ADMIN_PASSWORD` to a long password of your own and `TZ` to your time zone (for example
`America/Chicago`), then save (Ctrl+O, Enter, Ctrl+X). The panel uses port 8640 and Oxidized's web pages 8641;
if something else on the server already uses one of them, change `PANEL_HTTP_PORT` / `OXWEB_HTTP_PORT` there. Leave
`PANEL_DOMAIN` and `CLOUDFLARE_API_TOKEN` for now; they're only for HTTPS, below.

**4. Start it:**

```bash
sudo docker compose up -d
```

The first start downloads the panel and Oxidized, which takes a minute or two. The panel image is prebuilt for x86
and ARM (64-bit); to build it yourself instead, see [Building the panel yourself](#building-the-panel-yourself). When it's done,
`sudo docker compose ps` shows `oxidized-panel` as `healthy`.

**5. Set it up in the browser.** Go to `http://<server-ip>:8640` and log in as **admin** with the password from
`.env`. The Devices page shows **Getting started**:

1. **Add your devices.** Without LibreNMS: open **Extra devices**, click **Add device**, and enter a name, its
   address and its model (for example `routeros`); **Import CSV** adds many at once. With LibreNMS: connect it on
   Source & filters and click **Save and apply to Oxidized**.
2. **Set the backup login** on Credentials, under Default: a read-only account that works on your devices.
   Click **Save default**.

Oxidized starts within about a minute of the first device and backs everything up; the Devices page shows each
device's result. Until the first device is added, Oxidized waits and keeps restarting. That's normal, and the panel
says so.

**6. Finish:** change the admin password on the Account page, then delete the `PANEL_ADMIN_PASSWORD` line from
`.env` (it's only used on the very first start).

### Updating

```bash
cd /opt/oxidized-panel
git fetch --tags --force --prune --prune-tags
git checkout -q "$(git tag -l 'v*' --sort=-v:refname | head -n1)"
sudo docker compose pull
sudo docker compose up -d
```

This gets the newest panel and Oxidized images and restarts only what changed. With HTTPS, also rebuild Caddy
before the last command: `sudo docker compose --profile https build --pull caddy`, and put `--profile https` after
`docker compose` in the last command. What changed in each release is in [CHANGELOG.md](CHANGELOG.md). Admins see
"Update available" in the sidebar when a new release is out; its page has the release notes and these steps.

Your settings, devices, users and backups are in `.env`, `docker-compose.yml`, `config/` and `panel-data/`, which
updates never touch. To stay on a release, or go back to an older one, set `PANEL_VERSION` in `.env` to
its number (for example `PANEL_VERSION=1.2.0`), check out its tag (`git checkout -q v1.2.0`) and run the last two
commands again.

### Building the panel yourself

The compose file can build the panel from this folder instead of downloading it, for example to run changes of your
own or on a platform without a prebuilt image:

```bash
cd /opt/oxidized-panel
sudo docker compose build --pull panel
sudo docker compose up -d
```

The image you build replaces the downloaded one under the same name. To update, run `git checkout` as above and
these two commands again, not `docker compose pull`, which would put the prebuilt image back.

### Adding the panel to an existing Oxidized

The panel runs its own Oxidized container, so you move your existing Oxidized's folder (its `config` file, device
list and git repository) into the panel's `config` folder. Your device source, models, groups, credentials and the
whole backup history come along. Your old folder is only copied, never changed, so going back is always possible.

**Before you start**, do the [Install](#install) steps 1–3 (Docker, download, settings files), but **not** step 4.

**If your Oxidized runs in Docker** (the official image):

```bash
sudo docker ps -a --format '{{.Names}}  {{.Image}}'        # find your Oxidized container's name
sudo docker inspect <name> --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}'
```

The line ending in `/home/oxidized/.config/oxidized` shows its folder on this server. Stop and remove the container
(its folder stays), then copy the folder in:

```bash
sudo docker stop <name> && sudo docker rm <name>
sudo mkdir -p /opt/oxidized-panel/config
sudo cp -a <its folder>/. /opt/oxidized-panel/config/
```

If it was started from a compose file, also remove it from that file (or run `docker compose down` there), so it
doesn't come back.

**If Oxidized is installed directly on the server** (gem or package, run by systemd):

```bash
systemctl cat oxidized | grep -E '^(User|ExecStart)='       # the user it runs as
getent passwd <user> | cut -d: -f6                          # its home; the folder is <home>/.config/oxidized
sudo systemctl disable --now oxidized
sudo mkdir -p /opt/oxidized-panel/config
sudo cp -a <home>/.config/oxidized/. /opt/oxidized-panel/config/
sudo rm -f /opt/oxidized-panel/config/pid
```

If its config points at a device list or git repository outside that folder, copy those into
`/opt/oxidized-panel/config/` as well.

**Then, either way:**

1. Start it: `cd /opt/oxidized-panel && sudo docker compose up -d`.
2. Log in and open the **Service** page. The **Setup check** lists what still needs changing for Oxidized to work in
   Docker with the panel, typically: the API address (`rest:`), paths that pointed at the old location, and file
   ownership. Click **Fix these**: the panel changes those settings (keeping a copy of the old config, under Restore
   on the same page) and restarts Oxidized. Anything it can't fix itself is explained there.
3. Open **Devices**: your devices appear with their last results, and the history is all there. Click **Back up all
   devices now** to check that logins still work from the new container.

Your device source stays as it was (for example `router.db`). If you'd rather manage devices in the panel, add them
on the Extra devices page or connect LibreNMS on Source & filters, then click **Point Oxidized at this panel** there; "Go back to the previous
source" switches back. If Oxidized pushed to GitHub with a `githubrepo` hook, that keeps working; the GitHub page can
take it over.

If Oxidized used **file output** instead of git, the Setup check offers to switch to git. History, Changes, Search,
Compare and the GitHub push need git; the history starts from the next backup, and the old files stay where they are.

**To go back:** `cd /opt/oxidized-panel && sudo docker compose down`, then start your old Oxidized again:
`sudo systemctl enable --now oxidized` for an installed one, or, for Docker, the same way you first started it (its
`docker run` command, or `docker compose up -d` in its own folder). Its folder is exactly as you left it. Backups
taken while the panel ran are only in the panel's copy.

### HTTPS with Caddy (recommended)

The panel holds every device password and can run commands on them, so don't use it over plain HTTP outside a
trusted network. The `https` profile adds Caddy:

1. Point a DNS name at the server (a private IP is fine) and set `PANEL_DOMAIN` in `.env`.
2. `caddy/Caddyfile` gets certificates from Let's Encrypt through Cloudflare DNS, so nothing needs to be reachable
   from the internet. Put a Cloudflare API token (Zone → DNS → Edit, that zone only) in `.env`. For another DNS
   provider, or a server that's reachable on port 80, see the comments in the Caddyfile.
3. In `docker-compose.yml`, remove the panel's `ports:`, set `PANEL_PUBLIC_PORT` to `"443"` and
   `OXWEB_PUBLIC_PORT` to `"8443"`, and uncomment `PANEL_BEHIND_PROXY` (the comments there show each). Caddy must
   be the only way in: with `PANEL_BEHIND_PROXY` the panel trusts its `X-Forwarded-*` headers.
4. `sudo docker compose --profile https up -d` (the first time, this builds Caddy with the Cloudflare module), then browse to `https://<PANEL_DOMAIN>`. Oxidized's own web pages
   are at `https://<PANEL_DOMAIN>:8443`.

### Portainer (for example on a NAS)

Portainer's web editor has no project folder and can't build images, so use the prebuilt image and absolute
paths. The panel image runs on 64-bit x86 and 64-bit ARM; 32-bit ARM NAS models aren't supported.

1. Make two empty folders on the NAS, for example `/volume1/docker/oxidized-panel/config` and
   `/volume1/docker/oxidized-panel/panel-data`.
2. In Portainer: **Stacks → Add stack**, name it `oxidized-panel`, and paste this into the web editor (change the
   two folder paths to yours):

   ```yaml
   services:
     oxidized:
       image: oxidized/oxidized:latest
       container_name: oxidized
       restart: unless-stopped
       environment:
         TZ: ${TZ:-UTC}
       volumes:
         - /volume1/docker/oxidized-panel/config:/home/oxidized/.config/oxidized
       depends_on:
         panel:
           condition: service_healthy

     panel:
       image: ghcr.io/djfraz/oxidized-panel:${PANEL_VERSION:-latest}
       container_name: oxidized-panel
       restart: unless-stopped
       ports:
         - "8640:5000"     # the panel: 8640 on the NAS, 5000 inside the container (don't change 5000)
         - "8641:8081"     # Oxidized's web pages: 8641 on the NAS, 8081 inside the container (don't change 8081)
       environment:
         PANEL_ADMIN_PASSWORD: ${PANEL_ADMIN_PASSWORD:-}
         TZ: ${TZ:-UTC}
         OXIDIZED_URL: http://oxidized:8888
         OXIDIZED_CONTAINER: oxidized
         PANEL_PUBLIC_PORT: "8640"   # if you change 8640 above, change it here too
         OXWEB_PUBLIC_PORT: "8641"   # likewise 8641
       volumes:
         - /volume1/docker/oxidized-panel/config:/oxidized
         - /volume1/docker/oxidized-panel/panel-data:/data
         - /var/run/docker.sock:/var/run/docker.sock
       healthcheck:
         test: ["CMD", "python", "-c", "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5000/healthz')"]
         interval: 10s
         timeout: 5s
         start_period: 20s
   ```

3. Under **Environment variables** on the same page, add `PANEL_ADMIN_PASSWORD` (a long password) and `TZ` (for
   example `America/Chicago`). Click **Deploy the stack**.
4. Go to `http://<nas-ip>:8640` and continue with step 5 of Install. Afterwards, remove `PANEL_ADMIN_PASSWORD` from
   the stack's environment variables (it's only used on the very first start).

**Updating:** open the stack, click **Update the stack** and turn on **Re-pull image**. Your settings and backups
are in the two folders, which updates never touch. To stay on a release, add `PANEL_VERSION` (for example `1.2.0`)
to the stack's environment variables.

Run only one copy of the panel and Oxidized for the same devices: two would back everything up twice, and two
pushing to the same GitHub repository would get in each other's way.

### HTTPS with Nginx Proxy Manager

If you already run [Nginx Proxy Manager](https://nginxproxymanager.com/) (NPM), it can do HTTPS instead of Caddy,
all from NPM's web interface. The panel and Oxidized's web pages must be on the **same name**, on different ports
(for example `https://name` and `https://name:8443`): that's how one login covers both, because browsers share the
login across ports but not across names.

1. **Decide how NPM reaches the panel.**
   * **NPM on another machine:** keep the panel's `ports:`. NPM forwards to `<panel-host-ip>:8640` for the panel
     and `8641` for Oxidized's pages. If you can, let only NPM's address reach those two ports (firewall).
   * **NPM on the same Docker host:** put NPM and the panel on one Docker network and remove the panel's
     `ports:`, so NPM is the only way in. NPM then forwards to `oxidized-panel:5000` for the panel and `8081` for
     Oxidized's pages. For example, create a network `proxy` (Portainer: **Networks → Add network**, or
     `docker network create proxy`), add it to NPM's stack as an external network, and add this to the panel's
     stack (merge it with what's there):

     ```yaml
     services:
       panel:
         networks: [default, proxy]

     networks:
       proxy:
         external: true
     ```

   With `PANEL_BEHIND_PROXY` the panel trusts the `X-Forwarded-*` headers it receives, which is why only NPM
   should be able to reach it.
2. **Pick a free port on NPM's machine for Oxidized's pages**, for example `8443`, and publish it on the NPM
   container (in NPM's stack, under `ports:`, add `- "8443:8443"`).
3. **Panel settings:** in the panel's `environment:`, set these three (use your port from step 2):

   ```yaml
         PANEL_PUBLIC_PORT: "443"
         OXWEB_PUBLIC_PORT: "8443"
         PANEL_BEHIND_PROXY: "1"
   ```

4. **Add a proxy host in NPM** (Hosts → Proxy Hosts → Add):
   * **Details:** your name, scheme `http`, forward hostname / IP and port from step 1 (the panel's: `8640` or
     `5000`), **Block common exploits** on.
   * **SSL:** request a certificate and turn on **Force SSL** and **HTTP/2**. If the name isn't reachable from
     the internet, use a DNS challenge.
   * **Advanced:** this makes the same host also answer on the port from step 2 and send that to Oxidized's pages.
     Use `8641` if NPM forwards to the panel's host IP, or `8081` if it forwards to `oxidized-panel`; if you
     picked another port in step 2, change both `8443`s:

     ```nginx
     listen 8443 ssl;
     if ($server_port = 8443) {
       set $port 8641;
     }
     ```

   Save. The host must still show **Online**; if not, the Advanced lines didn't load.
5. **Make sure your browser can reach both ports on NPM.** `https://<name>` must answer on 443 *and* on the
   port from step 2. If your name points at your internet connection's public address and the router forwards
   only 443, the Oxidized link fails with "refused to connect". On your own network, the simplest fix is a local
   DNS record (for example in Pi-hole or your router) that points the name at NPM's LAN address. Away from home,
   use a VPN rather than forwarding ports: the panel holds device passwords, so it shouldn't be reachable from the
   internet, even with two-factor sign-in on. If you do forward ports, add an NPM **Access List** that allows only
   your own addresses.

Log in at `https://<name>` and click **Oxidized** in the menu: it opens `https://<name>:8443` without asking you to
log in again. Without step 2 and the Advanced lines, everything works except that link: behind HTTPS the login is
only sent over HTTPS, so a plain `http://...:8641` link would keep asking you to log in.

Caddy and NPM can't both use port 443 on the same machine. To keep Caddy next to an NPM that already has 443, map
Caddy's ports to others (for example `"8642:443"`; port 80 isn't needed with the DNS challenge) and set
`PANEL_PUBLIC_PORT` to match. The panel is then at `https://<PANEL_DOMAIN>:8642`.

### Environment

| Variable | Default | |
|---|---|---|
| `PANEL_ADMIN_PASSWORD` | | Creates the `admin` user on the first start |
| `PANEL_VERSION` | `latest` | Panel image to run: `latest`, or a release such as `1.2.0` to stay on it |
| `TZ` | `UTC` | Time zone the panel shows times in (e.g. `America/Los_Angeles`); set it on Oxidized too, for its logs |
| `OXIDIZED_URL` | `http://oxidized:8888` | Oxidized's API |
| `OXIDIZED_CONTAINER` | `oxidized` | Container name, for restart and logs |
| `OXIDIZED_DIR` | `/oxidized` | Where Oxidized's folder is mounted in the panel |
| `OXIDIZED_HOME_DIR` | `/home/oxidized/.config/oxidized` | The same folder, as Oxidized sees it |
| `OXIDIZED_UID` | `30000` | Owner of files the panel writes into Oxidized's folder |
| `PANEL_SOURCE_URL` | `http://panel:5000/source/nodes.json` | How Oxidized reaches the panel's device list |
| `PANEL_UPDATE_CHECK` | on | `0` stops the twice-daily check for a newer release on GitHub |
| `PANEL_MONITOR_INTERVAL` | `60` | Seconds between status checks (notifications, automatic push) |
| `PANEL_BEHIND_PROXY` | off | `1` behind Caddy or another HTTPS proxy |
| `PANEL_HTTP_PORT` / `OXWEB_HTTP_PORT` | `8640` / `8641` | Ports the panel and Oxidized web are published on (compose file, without Caddy) |
| `PANEL_PUBLIC_PORT` / `OXWEB_PUBLIC_PORT` | `8640` / `8641` | Ports the browser uses for the panel / Oxidized web (443 / 8443 behind Caddy) |

## GitHub backup

On the **GitHub** page: make a deploy key, add it to an **empty, private** repository with write access, enter the
repository's SSH address, test, and pick how it's pushed:

* **The panel pushes** (default). Every file gets an extension by device model (`routeros = .rsc`, `junos = .conf`,
  … editable on the page), so GitHub and editors highlight them. The panel keeps its own copy of the history in
  `panel-data/github-export.git` with the renamed files, commit for commit (same dates, authors and messages), and
  pushes within a minute of a change. Oxidized's repository keeps plain names. A file keeps the extension it was
  first given, so rebuilding the copy always gives the same commits.
* **Oxidized pushes**, with its built-in `githubrepo` hook: the repository as it is, plain file names, right after
  each backup. The panel writes the hook (using the same deploy key) and restarts Oxidized.

Then click **Push everything now** once to send the existing history.

Switching method or changing extensions renames files across the whole history, so the server's history no longer
matches: use **Replace what's on the server** once (a force push), or push to a new, empty repository. The same
button fixes a repository that was created with a README.

Keep the repository **private**: configs contain names in comments, public IPs, routing and firewall rules.
`single_repo: true` under `output.git` is required (one local repository).

## Groups and tags

* **Group**: exactly one per device, and Oxidized uses it: per-group logins (Credentials), the folder the config is
  saved in, and Oxidized's own filters. Set by group rules on Source & filters, or on the device's page; otherwise
  whatever LibreNMS sends (usually `default`).
* **Tags**: any number per device, panel only (Oxidized never sees them). They come from tag rules on Source &
  filters (every matching rule adds its tag), tags typed on a device's page, and optionally the device's LibreNMS
  device groups. Use them on Run commands ("tag: core" selects every core router) and on Devices (`tag:core` in the
  filter box, or click a tag).

## Running commands

Run commands → tick devices (or pick a whole group or model) → type commands → Run. Results appear per device in
Job history as they finish.

* **One script** sends the whole text as one SSH command. On RouterOS, wrap anything with
  `:local` in `{ }`. **Each line** runs the lines one at a time and shows each line's output separately.
* A device's output counting as **warning** means SSH worked, but the output contains a device error message
  (`bad command name`, `failure:`, `expected end of command`, `% Invalid input`…). With "stop at the first device
  that fails", one thread is safest for changes: it stops before touching the next device.
* **Back up afterwards** queues each successful device for an immediate Oxidized backup, so the change shows up
  in Changes and in notifications within a minute.
* Presets (admin) save commands you run often, e.g. `/system resource print` or a firewall audit.

**Two accounts.** By default commands run as the backup user (`oxidized`, read-only), so a typo can't change
anything. To push config, an admin sets up the **command account** on the Credentials page and picks it when
running; they must then type the number of devices to confirm. Create a separate RouterOS user for it, limited to
this server:

```
/user group add name=panel-push policy=ssh,read,write,ftp
/user add name=panel-push group=panel-push address=<panel server IP>/32 password="<long random password>"
```

For a one-off run with a different login, for example an admin account to change users, pick **Another account,
just for this run** and type its username and password. The password isn't saved anywhere; the job and audit log
show only the username.

**RouterOS permissions.** What each feature needs from the account's group (`policy=`), checked on RouterOS 7.24:

| Feature | Account | Needs |
|---|---|---|
| Backups | backup | `ssh,read` |
| Commands that change config | command | `ssh,read,write` |
| Sending a saved config back (Restore window: upload, dry run, import) | command | `ssh,read,write,ftp` (the file goes over SFTP) |
| Full restore (reset and restore) | command | `ssh,read,write,ftp,reboot,policy` |
| Binary backups (`.backup`) | command | `ssh,read,write,ftp,sensitive,policy,test` |
| Adding, removing or changing users | command or one-time | `policy` as well |

`policy` lets the account create and change any user, so it is effectively an admin: keep such an account limited
to the panel server's address, or use a one-time account for those jobs instead. Without `ftp`, RouterOS closes
the whole SSH session when the panel starts SFTP. A full reset gives the router a new SSH key; the panel expects
that after a reset it started and saves the new key (anywhere else, a changed key stops it, see Security).

Limits: jump hosts work for backups, not for Run commands. Commands run without a terminal, so anything that
asks a question (a reboot or reset prompt, a pager) won't get an answer; try new commands on one device first.

## Notifications

Every 60 seconds (env `PANEL_MONITOR_INTERVAL`), the panel compares Oxidized's status and the git history with the
last check and reports new events together: **failed**, **works again** and **changed**. Email (any SMTP server, e.g.
Google Workspace's `smtp-relay.gmail.com`), Telegram, a chat webhook (Slack, Google Chat, Discord, Mattermost) and
an Uptime Kuma **push** monitor are supported; Kuma also alerts if the panel itself stops checking. Use **Send a
test** after setting it up. Diffs go only into emails and Telegram messages, and only if ticked.

**Telegram:** in Telegram, message **@BotFather**, send `/newbot` and follow its steps; it gives you a bot token.
On the Notifications page, tick **Send to Telegram**, paste the token and click **Save notification settings**. Send
your new bot a message (or add it to a group and post there), click **Find chat ID**, copy the number into **Chat
ID**, save again and click **Send a test**. Long messages are cut to Telegram's 4096 characters.

## Security

### How secrets are stored

| What | Where | How |
|---|---|---|
| Panel users' passwords | `panel-data/panel.json` | One-way hashes (Werkzeug's scrypt with a random salt); the passwords themselves are never stored |
| Device logins for backups | Oxidized's `config` and `panel-data/panel.json` | **Plain text**: Oxidized must send them to devices, so it needs them readable |
| Command account, SMTP password, LibreNMS token, webhook URLs, Telegram bot token | `panel-data/panel.json` | Plain text, for the same reason |
| GitHub deploy key | `config/.ssh/github` | SSH private key, mode 600, usable only for that one repository |
| Session signing key, source token | `panel-data/panel.json` | Random, made on first start |

Everything the panel writes is mode 600 (umask 077). Encrypting the plain-text secrets with a key kept on the same
disk would add little, so protect the server instead: limit who can log in to it, keep backups of `panel-data/` and
`config/` encrypted, and never put them (or `.env`) in git. Use a **read-only** device account for backups, and a
separate command account limited to the panel server's address (see Running commands).

### What the panel does

* Roles: **viewer** (read), **operator** (back up, run read-only commands, Oxidized web), **admin** (everything).
* Logins lock for 60 s after 5 failures per address, and take the same time for unknown users. Sessions last 12
  hours; changing or resetting a password logs that user out everywhere, and Log out ends that login on the server
  too. Cookies are HttpOnly, SameSite=Strict, and HTTPS-only behind a proxy. Every form has a CSRF token.
* Two-factor sign-in (Account page): 6-digit codes from an authenticator app (TOTP), each usable once; 5 wrong codes
  lock that user's code step for 60 s; 10 one-time recovery codes, stored as hashes. Until the code is right, a
  login gets nothing, Oxidized's web pages included. On the Users page an admin can require it for admins or for
  everyone, and reset it for someone who lost their phone. If no one who could reset it can log in, run
  `docker exec oxidized-panel python twofactor.py off <username>` on the server.
* Pages are sent with a Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff` and `Cache-Control: no-store`.
  Passwords are never sent back to the browser: forms only show whether one is set, and the Raw config editor
  shows each secret as a `<hidden:…>` placeholder that keeps its value when saved.
* Oxidized's own web pages have no login, so publish no port for Oxidized: the panel serves them behind its login
  (operator or higher) and refuses requests started from other websites.
* The device list for Oxidized (`/source/nodes.json`) includes each device's backup login. It needs the source
  token, and is refused to anything that comes through the HTTPS proxy, so only Oxidized on Docker's network gets
  it. Make a new token on the Source page if it ever leaks.
* Run commands remembers each device's SSH key on first use and refuses to connect (sending nothing) if it changes.
  Forget a replaced device's key on the Service page. Oxidized's own backups check keys only with "Strict SSH" on
  (Settings).
* Twice a day the panel asks GitHub's API for the newest release of this project, to tell admins about updates
  (sidebar and the Updates page). Nothing about your install is sent. `PANEL_UPDATE_CHECK=0` turns it off.
* Command output is kept in `panel-data/jobs/`; config-change emails include diffs only if you tick that box, so
  keep "Hide secrets in saved configs" on.

### Know before you deploy

* **The Docker socket makes the panel root-equivalent on its host**, and admins can edit Oxidized's config,
  including hooks that run commands. Give the admin role only to people you'd give root on that server. (The panel
  uses the socket only to restart Oxidized and read its state and logs; it talks to a Unix socket, so a TCP socket
  proxy such as `docker-socket-proxy` isn't supported yet.)
* Hidden passwords (Raw config, forms) keep secrets off screens and out of screen shares. They don't stop an
  admin who sets out to read them: an admin can point a device at a host of their own, for example.
* Use HTTPS (see Install), keep the panel on a management network, and turn on two-factor sign-in (required for
  admins at least). The two-factor secrets sit in `panel-data/` with the password hashes: keep that folder's backups
  as private as the server.

To report a security problem, see [SECURITY.md](SECURITY.md): please report it privately, not in a public issue.

## Notes

* Model names in Credentials are lower case (`routeros`, `edgeos`, `airos`); that's how Oxidized matches them.
* A few device types back up through the device's web page instead of SSH, for example `cambium` (Cambium PMP 450)
  over plain HTTP. For those, add the model on Credentials and tick **http** under its connection methods.
  Cambium offers the config download only to **administrator** accounts, so `cambium` needs one: make a separate
  admin account just for backups. Oxidized saves Cambium's config file as it is, secrets included.
  **Test connection** on the Extra devices page checks SSH logins only, so test these with **Back up now**.
* Ruby YAML tags in Oxidized's config (e.g. `delimiter: !ruby/regexp /:/` for a CSV source) are kept as they are
  when the panel saves the config. Comments and the original layout are not: the file is rewritten (the previous
  version is kept in `panel-data/config-backups/`).
* Group-based credentials need the group in the git path. With groups, set `single_repo: true` under
  `output.git` so every device stays in one repository (the panel can read either layout).
* Updating: see [Updating](#updating).

## Tests

```bash
pip install -r requirements.txt
python tests/run.py          # or: python tests/run.py github
```

Needs git and OpenSSH (`ssh`, `ssh-keygen`). Each test file runs in its own temporary folder against fake Oxidized,
LibreNMS, Docker, SSH, SMTP and webhook servers on 127.0.0.1, so nothing real is touched. `test_panel.py` covers
the pages, roles, CSRF, the device source, commands and jobs, notifications, the Oxidized web proxy and the
restore help; `test_no_librenms.py` covers a fresh install, joining an existing Oxidized and the Setup check;
`test_github.py` covers both push methods, file extensions, incremental and rebuilt exports,
"Replace what's on the server" and automatic push. The tests also run on GitHub before each release's image is
built.

## Questions, ideas and bugs

* **Questions and help:** ask in [Discussions → Q&A](https://github.com/DJFraz/oxidized-panel/discussions/categories/q-a).
* **Ideas for new features:** [Discussions → Ideas](https://github.com/DJFraz/oxidized-panel/discussions/categories/ideas).
* **Bugs:** open an [issue](https://github.com/DJFraz/oxidized-panel/issues) with the panel version (bottom of the
  sidebar), what you did, and what happened. Leave out passwords, tokens and real config contents.
* **Security problems:** report them privately, as [SECURITY.md](SECURITY.md) explains.

## License

MIT, see [LICENSE](LICENSE). Oxidized itself is Apache-2.0 and is not included here; the panel runs next to
the official `oxidized/oxidized` image.
