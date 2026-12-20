# PatchWatch

A small self-hosted web service that, for each thing you run at home (or anywhere else):

1. reads the **installed version** from the service itself (HTTP API, SSH command, Docker, or typed in by hand),
2. finds the **latest release** and its date (GitHub releases, vendor feeds, endoflife.date, or the device's own update check),
3. looks up **CVEs that affect the exact installed version** (NVD and OSV.dev), flags the ones in CISA's
   Known Exploited Vulnerabilities list, adds the EPSS exploit probability, and says whether updating fixes them,
4. keeps a **history** of every version change: when it was applied and how long after its release,
5. tells you: dashboard, Home Assistant push, e-mail digest, Homer card.

Python/FastAPI, SQLite, one container. No agents on the monitored hosts.

## Install (any Docker host)

```bash
git clone <this repository> /opt/patchwatch && cd /opt/patchwatch
cp .env.example .env && nano .env                   # time zone, tokens, SMTP (all optional)
mkdir -p config/ssh data
ssh-keygen -t ed25519 -N "" -C patchwatch -f config/ssh/id_ed25519
cp config/config.example.yaml config/config.yaml
nano config/config.yaml                             # your items and notification targets
docker compose up -d --build
```

Dashboard: `http://<docker-host>:8099` (shown as `patchwatch.lan` below). To serve it over HTTPS, put any reverse
proxy in front of port 8099.
There is no login by default: set `PW_AUTH=user:password` in `.env`, or restrict access at your reverse proxy,
before exposing it beyond a network you trust.

The first check starts a minute after the container does, then every 6 hours. That first run only pushes
for actively exploited CVEs, so it does not page you for every old finding.

## Read-only SSH user

Items detected over SSH log in as `patchwatch` with `config/ssh/id_ed25519.pub`. Host keys are pinned on first
contact in `data/known_hosts`; a changed key is refused until you delete that host's line.

| Host | Setup | Notes |
|---|---|---|
| Proxmox nodes, Pi-hole LXCs, Ubuntu | `adduser --disabled-password patchwatch`, put the public key in `~patchwatch/.ssh/authorized_keys` | No sudo needed for `pveversion`, `apt-cache policy`, `pihole -v` |
| Docker hosts | as above, plus a sudoers line: `patchwatch ALL=(root) NOPASSWD: /usr/bin/docker inspect *, /usr/bin/docker image inspect *` and `docker: "sudo -n /usr/bin/docker"` on the item | Avoids adding the user to the `docker` group, which is root-equivalent |
| pfSense | System > User Manager: user with the key and the "User - System: Shell account access" privilege | `pfSense-upgrade -c` (latest version) needs an admin-group user; without it the installed version and CVEs still work |
| Synology DSM | SSH only admits members of `administrators`; use a dedicated account and set `ssh.hosts.<ip>.user` | Only reads `/etc.defaults/VERSION` |

## Proxmox nodes: one locked-down command

On Proxmox nodes PatchWatch does not get a shell. `host-scripts/` holds the two scripts installed on each node:

- `/usr/local/sbin/patchwatch-probe` (root-owned): a fixed list of read-only probes (`pve-version`,
  `pve-candidate`, `pihole-version <ctid>`, `pihole-docker-version <ctid> <container>`, `frigate-version <ctid>`,
  `docker-image <ctid> <container>`, `component <ctid> <container|-> <name>`). It reaches into LXCs with `pct exec`, so nothing is installed inside them.
- `/usr/local/bin/patchwatch-gate`: the forced command on the SSH key. It accepts only
  `patchwatch-probe` plus up to four plain words and refuses everything else.

The `patchwatch` user has no password, its `authorized_keys` is root-owned with `command=...,restrict`, and its
only sudo rule is the probe script. Items use `host:` = the node and `ctid:` = the container ID, with the
`proxmox-probe`, `pihole-probe`, `pihole-docker-probe`, `frigate-probe` and `docker` presets. If a container
moves to another node, change its `host:`. To add a probe, add a `case` branch to the script on each node.

**Other Linux hosts** use `host-scripts/patchwatch-host-probe` as the key's forced command. It runs
unprivileged and answers two fixed questions: `os` and `ik-llama-build`. The second reads the build's commit
through one exact sudo rule (`patchwatch ALL=(<build user>) NOPASSWD: <path>/llama-server --version`; set the user and path at the top of the script). Software built
from source has no version number, so the `ik-llama` preset compares that commit with the newest one upstream
and reports how many commits behind it is.

Do not point SSH items at a host until its account exists: repeated failed logins can trip
sshguard (pfSense) or auto-block (Synology) against PatchWatch's address.

## Presets

A preset is a named recipe for one product: how to read its installed version, where to find the latest
release, and which CVE feed matches it. The built-in ones are the YAML files in [`presets/`](presets):

`plex` `homeassistant` `frigate` `unifi` `openwebui` `ollama` `npm` `mealie` (HTTP) ·
`pihole` `proxmox` `pfsense` `dsm` `php` `nginx` `ubuntu` (SSH) · `docker` (any container) · `manual` ·
`ha-update` `ha-device` `pfsense-ha` `blueiris-ha` (from Home Assistant) ·
`proxmox-probe` `pihole-probe` `pihole-docker-probe` `frigate-probe` `ubuntu-probe` `ik-llama` (through the host scripts).

**Your own presets** go in a `presets` folder next to `config.yaml` (`config/presets/*.yaml`). They are read
at the start of every check, on top of the built-in ones, so no rebuild or restart is needed. Each file is a
mapping of preset name to definition and can hold several:

```yaml
myapp:
  detect: {type: http, url: '{url}/api/status', json: app.version}
  latest: {type: github_release, repo: owner/myapp}
  cve:
    - nvd: 'cpe:2.3:a:vendor:myapp:{version}:*:*:*:*:*:*:*'

plex-synology:               # a built-in with one part replaced
  extends: plex
  latest: {type: http, url: 'https://plex.tv/api/downloads/5.json', json: 'nas.Synology (DSM 7).version'}
```

`{url}`, `{host}`, `{token}`, `{container}`, `{entity}` and any other plain value set on the item are filled in
from it. A preset with the name of a built-in replaces it. With `extends`, the preset's own top-level blocks
(`detect`, `latest`, `cve`, `eol`) replace the parent's. A mistake in a preset file shows as a configuration
error on the dashboard, naming the file and preset, and the last good configuration stays in use.
A preset that would be useful to others is welcome as a pull request adding a file to `presets/`.

`docker` uses the image's version tag when it has one (add a `latest:` block to compare it). For `:latest`-style
tags it compares the local image digest with the registry (Docker Hub, GHCR, lscr.io), which tells you a newer
image exists but gives no version number, so no CVE matching. Pin a version tag to get both.

Custom items take three optional blocks:

```yaml
detect: {type: http, url: ..., json: "a.b[2].c" | regex: "v([\\d.]+)", headers: {...}}
        {type: ssh, host: ..., command: ..., regex: ...}
        {type: docker, host: ..., container: ...}        {type: manual}
latest: {type: github_release, repo: owner/name}         {type: github_tags, repo: ...}
        {type: endoflife, product: php}                  # latest within the installed branch + EOL date
        {type: http, url: ..., json: ..., date_json: ...}
        {type: ssh, host: ..., command: ..., regex: ..., uptodate_regex: ...}
        {type: fixed, version: "1.2.3"}
cve:    "cpe:2.3:a:vendor:product:{version}:*:*:*:*:*:*:*"       # NVD
        [{nvd: "cpe:..."}, {osv: {ecosystem: PyPI, name: package}}]
eol:    {product: proxmox-ve}                             # endoflife.date slug
```

**Components** - what each item is built on. Add `components: [php, nginx, os]` to an item that has `host`
(its Proxmox node), `ctid` and, for Docker, `container`. Each entry becomes a child item whose version is read
inside the container by the node's `patchwatch-probe component` query, then checked for the latest release in
its branch, end of life and CVEs. Names: `php nginx openresty node python openssl java mongodb mariadb postgres`,
plus `os` (the image's base OS) and `host-os` (the LXC). The Components filter on the dashboard groups them by
technology, which answers "what uses PHP?". Component CVEs only reach the Homer card when critical or known to be
exploited, and new component releases never notify, because the fix is a newer image from the maintainer.
Use `{name: python, cve: false}` where a distribution patches a package without changing its version
(Debian's Python and OpenSSL): matching CVEs by version number there produces false alarms.

**Home Assistant as a source** - `preset: ha-update` with `entity: update.something` reads the installed and
latest version from one of Home Assistant's update entities; `preset: ha-device` reads the `sw_version` of the
device an entity belongs to (needs an admin token). Both use the Home Assistant url and token from `settings`.
Some integrations only read a device's version when they load. With `reload_when_outdated: true` on the detect
block (the `blueiris-ha` preset sets it), PatchWatch reloads the integration when the item looks out of date and
reads the version again: at most once a day on scheduled checks, and always on a manual re-check. A reload
briefly resets that integration's entities.

Dismissing a false match: add `ignore_cves: [{id: CVE-2020-5742, reason: "why"}]` to the item. The CVE stays
visible in the item's panel, marked Ignored, but leaves the counts, the Homer card and notifications.

Finding the right CPE for something new: `GET /api/cpe-search?q=frigate` lists vendor:product pairs from NVD.

## Integrations

**Homer** - PatchWatch answers like What's Up Docker, so Homer's built-in card works:

```yaml
- name: "PatchWatch"
  type: "WUD"
  logo: "https://patchwatch.example.com/badge.svg"   # live badge: "2 exploited" / "5 CVEs" / "3 updates" / "up to date"
  url: "https://patchwatch.example.com"
```

**Home Assistant** - pushes use the `notify.*` service named in the config. For a sensor as well:

```yaml
rest:
  - resource: http://patchwatch.lan:8099/api/summary
    scan_interval: 900
    sensor:
      - {name: "PatchWatch updates", value_template: "{{ value_json.outdated }}"}
      - {name: "PatchWatch exploited CVEs", value_template: "{{ value_json.kev }}"}
```

**Test the channels:** `curl -X POST http://patchwatch.lan:8099/api/test/home_assistant` (or `email`, `digest`).

## API

`GET /api/items` · `GET /api/items/{id}` · `POST /api/check` · `POST /api/items/{id}/check` ·
`POST /api/items/{id}/manual {"version": "..."}` · `GET /api/events` · `GET /api/summary` · `GET /badge.svg`

## Reading the CVE column honestly

- "None known" means NVD/OSV list nothing for that vendor:product at that version. It is only as good as the
  CPE name. Open an item to see which source it used; if a product you know has CVEs always shows none,
  check its CPE with `/api/cpe-search`.
- NVD analysis can lag a disclosure by days. The latest-version column is the faster signal for a fresh fix.
- CVEs in bundled components (the PHP or nginx inside an appliance) are not attributed to the appliance.
  Track the component as its own item where it matters.
- No CVE source is set for Mealie, Blue Iris, or containers tracked by digest.

## Licence

MIT. See [LICENSE](LICENSE).
