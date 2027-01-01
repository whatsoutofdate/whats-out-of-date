# What's Out of Date

A small self-hosted web service that, for each thing you run at home (or anywhere else):

1. reads the **installed version** from the service itself (HTTP API, SSH command, Docker, or typed in by hand),
2. finds the **latest release** and its date (GitHub releases, vendor feeds, endoflife.date, or the device's own update check),
3. looks up **CVEs that affect the exact installed version** (NVD and OSV.dev), flags the ones in CISA's
   Known Exploited Vulnerabilities list, adds the EPSS exploit probability, and says whether updating fixes them,
4. keeps a **history** of every version change: when it was applied and how long after its release,
5. tells you: dashboard, ntfy, Discord / Slack / Gotify or any webhook, Home Assistant push, e-mail digest, Homer card.

Python/FastAPI, SQLite, one container. No agents on the monitored hosts.

![Dashboard: every tracked service with its installed and latest version, status and known CVEs](docs/screenshots/dashboard.png)

Opening a service shows what it relies on, its known vulnerabilities and its version history:

![Item panel for Nginx Proxy Manager, listing the components it relies on](docs/screenshots/item.png)

## Install (any Docker host)

```bash
mkdir -p /opt/whats-out-of-date/config/ssh /opt/whats-out-of-date/data && cd /opt/whats-out-of-date
RAW=https://raw.githubusercontent.com/whatsoutofdate/whats-out-of-date/main
curl -fsSLO $RAW/docker-compose.yml
curl -fsSL $RAW/.env.example -o .env
curl -fsSL $RAW/config/config.example.yaml -o config/config.yaml
nano .env                                           # time zone; tokens can go here or on the settings page
nano config/config.yaml                             # your items and notification targets
docker compose up -d
docker logs wood                                    # the generated admin password, shown once
```

To update: `docker compose pull && docker compose up -d`. What changed is in [CHANGELOG.md](CHANGELOG.md). To build it yourself, clone the repository and
run `docker compose up -d --build`. The image is published for amd64 and arm64: `latest` is the newest
release, a version such as `0.6.0` pins one, and `edge` follows the `main` branch. `dev` is built from the
`dev` branch, where changes are tried before they reach `main`: expect it to break now and then.

Dashboard: `http://<docker-host>:8099` (shown as `wood.lan` below). Adding `#item=<id>` to that address opens one
item's panel directly. To serve it over HTTPS, put any reverse
proxy in front of port 8099.

A fresh install already tracks one thing, itself, so the dashboard has real data after the first check.
The first check starts a minute after the container does, then every 6 hours. That first run only pushes
for actively exploited CVEs, so it does not page you for every old finding.

## Login

What's Out of Date always asks you to sign in, and there is no default password. On its first start it creates the
user `admin` with a generated password and prints it once to the log:

```bash
docker logs wood 2>&1 | grep -B2 -A3 "password:"
```

User names are not case sensitive (`Admin` works too); passwords are. Only salted hashes are stored, in
`data/auth.json`. Change your password under **Settings > Account**.

**Lost it?** Replace it from the Docker host. It takes effect at once, with no restart:

```bash
docker exec wood python -m app.password                  # new generated password for admin
docker exec -it wood python -m app.password --set        # type your own
docker exec wood python -m app.password --user sam       # for another account
```

If the account does not exist it is created as an admin, so this always gets you back in.

**Users** (Settings > Users) are admins or viewers. An admin can change everything. A viewer can see the
dashboard and start checks, and nothing else.

**API keys** (Settings > API keys) are for scripts, agents and integrations. A key has a name and a role, is
shown once when it is created, and can be revoked. Send it with each request:

```bash
curl -H "Authorization: Bearer wood_..." http://wood.lan:8099/api/summary
```

A viewer key can read everything and start checks; an admin key can also change settings. Scripts can use
`curl -u user:password` instead.

Settings in `.env`:

| Setting | Effect |
|---|---|
| `WOOD_AUTH=` (empty, the default) | Accounts as described above |
| `WOOD_AUTH=user:password` | Adds one admin account with fixed credentials, and no password is generated |
| `WOOD_AUTH=off` | No login at all: everyone is an admin. Only for use behind a reverse proxy that has its own |
| `WOOD_PUBLIC_STATUS=true` | Lets `/api/summary`, `/api/containers` and `/api/v1/checks/` answer without signing in, for things that cannot send an API key. They list the name of every tracked item and whether it is out of date |
| `WOOD_TRUSTED_PROXIES=192.168.0.5` | The address (or addresses and networks, comma separated) of your reverse proxy. See below |

`/healthz` and `/badge.svg` (a count such as "3 updates") never need a login. Ten wrong passwords or keys from
one address within ten minutes lock that address out for a minute.

**Behind a reverse proxy**, every visitor appears to come from the proxy's address, so ten wrong guesses by
anyone would lock out everyone. Set `WOOD_TRUSTED_PROXIES` to the address the proxy connects from and the
lockout counts each visitor's own address instead, taken from the `X-Forwarded-For` header the proxy adds
(Nginx Proxy Manager, Traefik and Caddy all add it). Name only your proxy: the header is believed only from
the addresses listed, because anyone else could make it up. If the proxy runs in Docker on the same host,
its address is the Docker network gateway, usually `172.17.0.1` or another `172.x` address; the lockout
message in the log shows which address was counted.

## Settings page

**Settings** on the dashboard (admins only, apart from Account) has:

- **Configuration** - an editor for `config.yaml` and your own preset files. **Check** tells you what is wrong
  without saving. **Save** only writes a file that loads cleanly, keeps the version it replaces in
  `data/config-backups`, and applies it at once. Comments and layout are kept exactly as you type them.
- **Secrets** - values for the `${NAME}` placeholders in the configuration (tokens, SMTP password, webhook
  addresses), so you do not need a `.env` file for them. A saved value is kept in `data/secrets.json`, readable
  only by the container, and is never shown again. A value set in the environment takes priority.
  **Generate** makes a random password for an account you are creating for WOOD on another system, and shows
  it until you leave the page so you can copy it there.
- **SSH keys** - the public key to put on each host, a button to create or replace the key, the two lines
  that set a host up from this server, and a list of the hosts read over SSH with the key each accepts.
  See [The SSH key](#the-ssh-key).
- **E-mail** - how e-mail is sent, a button to send a test message, the lines to put in the configuration
  for each kind of mail account, and the sign-in for a Microsoft account. See [E-mail](#e-mail).
- **Theme**, under your name in the menu - the colours of the pages. See [Themes](#themes).
- **API keys**, **Users** and **Change password** - see Login. A new user's password is generated when you
  leave the field empty, and Change password has a Generate button too.

The settings page writes to the `config` folder. To make that impossible, mount it read-only
(`./config:/config:ro` in `docker-compose.yml`) and edit the files by hand, as before.

Whoever can edit the configuration decides which commands What's Out of Date runs over SSH and where it sends its
tokens, so give the admin role, and admin API keys, only to people and tools you would give that to.

## Read-only SSH user

Items detected over SSH log in as `wood` with the key in `config/ssh/`. Its public half, the line to put
on each host, is shown with a Copy button under **Settings > SSH keys**, where the key is also
created and replaced (see [The SSH key](#the-ssh-key)). Host keys are pinned on first
contact in `data/known_hosts`; a changed key is refused until you delete that host's line.

| Host | Setup | Notes |
|---|---|---|
| Proxmox nodes, Pi-hole LXCs, Ubuntu | `adduser --disabled-password wood`, put the public key in `~wood/.ssh/authorized_keys` | No sudo needed for `pveversion`, `apt-cache policy`, `pihole -v` |
| Docker hosts | as above, plus a sudoers line: `wood ALL=(root) NOPASSWD: /usr/bin/docker inspect *, /usr/bin/docker image inspect *` and `docker: "sudo -n /usr/bin/docker"` on the item | Avoids adding the user to the `docker` group, which is root-equivalent. Enough for `preset: docker`; for `components` in containers use the locked-down probe below |
| pfSense | A user whose key can only read the version file: see [pfSense, step by step](#pfsense-step-by-step) | Needs no admin rights |
| Synology DSM | SSH only admits members of `administrators`; use a dedicated account and set `ssh.hosts.<ip>.user` | Only reads `/etc.defaults/VERSION` |

## Proxmox nodes: one locked-down command

On Proxmox nodes What's Out of Date does not get a shell. `host-scripts/` holds the two scripts installed on each node:

- `/usr/local/sbin/wood-probe` (root-owned): a fixed list of read-only probes (`pve-version`,
  `pve-candidate`, `pihole-version <ctid>`, `pihole-docker-version <ctid> <container>`, `frigate-version <ctid>`,
  `docker-image <ctid> <container>`, `component <ctid> <container|-> <name>`, `origin <ctid> <container|-> <name>`,
  `distro-cves <ctid>`, `build-version <name>`). It reaches into LXCs with `pct exec`, so nothing is installed inside them.
- `/usr/local/bin/wood-gate`: the forced command on the SSH key. It accepts only
  `wood-probe` plus up to four plain words and refuses everything else.

The `wood` user has no password, its `authorized_keys` is root-owned with `command=...,restrict`, and its
only sudo rule is the probe script. Items use `host:` = the node and `ctid:` = the container ID, with the
`proxmox-probe`, `pihole-probe`, `pihole-docker-probe`, `frigate-probe` and `docker` presets. If a container
moves to another node, change its `host:`. To add a probe, add a `case` branch to the script on each node.

**Install script.** `host-scripts/install-proxmox-node.sh` does the steps above. Copy it to the node together
with `wood-probe`, `wood-gate`, `wood-probe.conf` and your `config/ssh/id_ed25519.pub`, all in one folder, and run it as root:

```sh
sh install-proxmox-node.sh
```

It is written to be read first: one command per line, each with a comment saying what it does. It needs
`sudo`, which Proxmox does not come with (`apt install sudo`), and it installs no software itself.
`host-scripts/uninstall.sh` removes everything it added, including the `wood` user.

**A second copy of What's Out of Date**, such as a test copy, should have its own key and its own user on
each host, so that replacing one copy's key can never lock the other out. Both install scripts take the
user's name as an optional word, which must be `wood-` followed by a name:

```sh
sh install-proxmox-node.sh wood-dev
```

That creates `wood-dev` with its own login file and sudo rule and leaves the `wood` user as it is. Then tell
that copy which user to log in as: `user: wood-dev` under `ssh:`, or on one host's line under `ssh.hosts`.
`sh uninstall.sh wood-dev` removes that user only; the two scripts and the settings file stay while another
user needs them.

## Linux and Docker hosts: the same locked-down command

A plain Linux or Docker host can be locked down the same way, which is the safer choice for Docker hosts:
reading versions inside containers needs `docker exec`, and a shell account allowed to run that is as good as root.

**Install script.** `host-scripts/install-linux-host.sh` does steps 1 to 3 on Debian and Ubuntu. Copy it to
the host together with `wood-host-probe`, `wood-gate`, `wood-probe.conf` and your `config/ssh/id_ed25519.pub`, all in one folder,
run `sh install-linux-host.sh` as root, then do step 4. Like the Proxmox one it is commented line by line,
needs `sudo` to be installed already, and is undone by `host-scripts/uninstall.sh`. By hand, the steps are:

1. Install `host-scripts/wood-host-probe` as `/usr/local/sbin/wood-probe` (root-owned, mode 755) and
   `host-scripts/wood-gate` as `/usr/local/bin/wood-gate`.
2. Give the `wood` user one sudo rule: `wood ALL=(root) NOPASSWD: /usr/local/sbin/wood-probe`.
3. Put the key in a root-owned `authorized_keys` as `command="/usr/local/bin/wood-gate",restrict ssh-ed25519 ...`.
4. Tell What's Out of Date the host answers probes instead of shell commands:

```yaml
ssh:
  hosts:
    192.168.0.20: {probe: true}
```

The probes are `os`, `docker-image <container>`, `component <container|-> <name>`, `origin <container|-> <name>`, `distro-cves` and
`build-version <name>` (see [Software built from source](#software-built-from-source)), with the same fixed list
of components as on a Proxmox node. Items on that host need no other change: `preset: docker` and `components:`
pick the probe automatically.

### Software built from source

Software you compiled yourself can be in any folder, so the host has to say where it is. That goes in a
small settings file **on the host being checked**, `/etc/wood-probe.conf`, with one line for each program:
a name, the user to run it as, and the full path.

```
MyApp   User1   /home/User1/myapp/myapp
```

What's Out of Date then asks the host for `wood-probe build-version MyApp`. The host looks the name up in
its own file, runs that program with `--version` as that user, and sends back what it prints. Only the
name travels over SSH: the path and the user never do, so the SSH key cannot be used to run anything
that is not in the file.

1. **Edit the file on the host**, as root: `sudo nano /etc/wood-probe.conf`. The install script puts it
   there with an explanation and an example, all switched off. Add your line without a `#` in front.
2. **Check it**, still on the host: `sudo wood-probe check-settings`. It goes through the file and says for
   each line whether it can be used, and why not.
3. **Add a preset and an item** in What's Out of Date. The preset says what to ask and how to pick the
   version out of the answer:

```yaml
# config/presets/myapp.yaml
myapp:
  detect: {type: ssh, host: '{host}', command: wood-probe build-version MyApp, regex: '(\d+\.\d+(\.\d+)?)'}
  latest: {type: github_release, repo: owner/myapp}
```

The rules for a line:

- **The user is never root.** A program built by hand is not run as root to read a version number. Use the
  user who owns the build when it is in a home folder; anywhere else, such as `/opt` or `/usr/local`, use a
  user with no rights of its own, such as `nobody`.
- **The path starts with `/`** and has no spaces in it.
- **The program is run with `--version`** and nothing else.
- **Only root may be able to change the file**, or the checks refuse to use it.
- **The install script never replaces the file**, so your lines survive an update of the host scripts.
  `uninstall.sh` removes it together with the scripts.

Both the Linux and the Proxmox script have this probe. On a Proxmox node it is for software built on the
node itself.

Some software has no version number, only the commit it was built from.
[ik_llama.cpp](https://github.com/ikawrakow/ik_llama.cpp) is one. List it on the host under the name
`ik-llama`, and use a preset that compares that commit with the newest one upstream and reports how many
commits behind it is:

```yaml
# config/presets/ik-llama.yaml
ik-llama:
  detect: {type: ssh, host: '{host}', command: wood-probe build-version ik-llama, regex: 'version: \d+ \(([0-9a-f]{7,40})\)', commit: true}
  latest: {type: github_commits, repo: ikawrakow/ik_llama.cpp, branch: main}
```

The earlier name of this question, `wood-probe ik-llama-build`, still works and reads the same `ik-llama`
line. **If you used it before this release**, its two settings were at the top of the probe script and are
lost when the script is updated: put them in `/etc/wood-probe.conf` as a line named `ik-llama`.

## pfSense, step by step

What's Out of Date reads one file on the firewall, `/etc/version`, over SSH. The key it logs in with is
locked to that one command, so it cannot open a shell or change anything. The latest version comes from
Netgate's public list of releases, so nothing on the firewall needs admin rights.

1. **Get the public key.** In What's Out of Date, open **Settings > SSH keys**. Under **SSH public
   key** there is one long line starting with `ssh-ed25519`. Press **Copy**. This is the public half of
   the key: it is safe to paste into other systems.

Steps 2 to 7 are done in pfSense's web page.

2. **Turn on SSH.** In pfSense go to **System > Advanced > Admin Access**. Under **Secure Shell**, tick
   **Enable Secure Shell** and set **SSHd Key Only** to **Public Key Only**, then **Save**. With that
   setting nobody can log in over SSH with a password, which matters in step 4. If you log in to the
   firewall over SSH with a password yourself, add your own key to your own user first.
3. **Create the user.** Go to **System > User Manager** and click **Add**. Set **Username** to `wood`.
4. **Give it a password you will not use.** pfSense insists on one. Type a long random password and do
   not keep it: this user only ever logs in with the key.
5. **Paste the key, with the lock in front.** In **Authorized SSH Keys**, type the text below, then a
   space, then paste the line from step 1, all on one line:

   ```
   command="cat /etc/version",restrict
   ```

   The finished line looks like `command="cat /etc/version",restrict ssh-ed25519 AAAA... wood`.
   `command=` means that whatever this key asks for, the firewall runs `cat /etc/version` (print the
   version file) and nothing else. `restrict` switches off everything else SSH can do, such as tunnels.
6. **Save**, then open the user again with the pencil icon.
7. **Allow it to log in over SSH.** Under **Effective Privileges** click **Add**, pick
   **User - System: Shell account access**, and **Save**. Without this pfSense refuses the login. The
   lock from step 5 still applies, so the user gets the one command and no shell.

That is everything on the firewall. No firewall rule is needed when What's Out of Date sits on the LAN
side and pfSense still has its default "allow LAN to any" rule. The last two steps are done in
What's Out of Date's own web page, not in pfSense.

8. **Tell What's Out of Date about the firewall.** In What's Out of Date, open **Settings >
   Configuration** and add this line to the `items:` list, with your firewall's address, then save:

   ```yaml
   - {name: pfSense, group: Network, preset: pfsense, host: 192.168.0.1, user: wood}
   ```

   Use `preset: pfsense-plus` if the firewall runs pfSense Plus (versions like 26.07).

   `user: wood` is the user from step 3. Naming it on the item means this works whatever user your other
   SSH hosts log in as.

9. **Check it.** Still in What's Out of Date, open the new item on the dashboard and press **Re-check
   this item**. It should show the installed version, such as 2.8.1, and the latest one.

If it fails with a login error, do not keep retrying: after a few failed logins pfSense stops answering
that address for a few minutes, and the error changes to a timeout. Check that the key is on one line,
that step 7 was saved, and that `user:` in step 8 matches the user from step 3, then wait a few minutes and try again.

To undo all of this, delete the `wood` user in **System > User Manager**.

## Blue Iris, step by step

What's Out of Date asks Blue Iris's own web server which version it is, logging in as a Blue Iris user.
The password itself is never sent: Blue Iris logs in with a one-time code worked out from it.

**Decide first what rights the user gets.** Either works, and you can change your mind later by ticking
or unticking one box in Blue Iris.

| | A plain user (every box unticked) | An administrator |
|---|---|---|
| Installed version | yes | yes |
| Latest version | from the vendor's change log, which What's Out of Date reads from the internet | the same, and also Blue Iris's own update check: the list its **News and Updates** window shows |
| When Blue Iris itself has noticed a newer version | used if it says so at login, which it does not always do | always asked |
| When the maintenance plan ends | yes | yes |
| The newest release Blue Iris marks as stable | no | yes, shown when you open the item |
| The vendor's news line, such as a security notice | no | yes, shown when you open the item |
| What the login could do if it leaked | nothing: it cannot view cameras or clips | everything an administrator can: view cameras, change settings, install updates |

What's Out of Date only ever reads. As an administrator it asks one more read-only question, the update
check, and nothing else. The plain user is the safer choice and is enough for most people: the change log
names every release. Choose the administrator if the Blue Iris PC's own view of updates matters more to
you than keeping this login harmless, or if What's Out of Date cannot reach the internet.

**The maintenance plan.** Blue Iris installs releases made up to the day its maintenance plan ends.
What's Out of Date shows that day when you open the item, and in the dashboard row during the plan's
last 30 days and after it has ended. It is information only: it is not counted as end of life.

1. **Check the web server is on.** In Blue Iris open **Settings** (the gear icon) and the **Web server**
   tab. **Enabled** must be ticked. Note the port number shown there: 81 on a new install, but yours
   may differ (8080, for example).
2. **Create the user.** Open the **Users** tab and add a user. Set **Name** to `wood` and give it a
   long random **Password**. What's Out of Date can make one for you: in its own web page, in another
   browser tab, open **Settings > Secrets**, type the name `BLUEIRIS_PASSWORD`, press **Generate** and then
   **Save secret**. Copy the password it shows into Blue Iris. It is shown only until you leave that page.
3. **Take away what it does not need.** Under **Privileges**, untick every box: **Administrator**,
   **PTZ/control**, **Audio listen/talk**, **View clips**, **Create clips** and the rest. Reading the
   version needs none of them. Under **Notifications**, untick the boxes too. Click **OK**.
   If you chose the administrator in the table above, leave **Administrator** ticked and untick the rest.

The remaining steps are done in What's Out of Date's own web page, not in Blue Iris.

4. **Save the login in What's Out of Date.** Under **Settings > Secrets**, save two secrets: name
   `BLUEIRIS_USER` with the user name, and name `BLUEIRIS_PASSWORD` with the password, unless you already
   saved it in step 2. Saved here, they stay out of the configuration file.
5. **Add Blue Iris as an item.** Under **Settings > Configuration**, add this with the address of the
   Blue Iris PC and the port from step 1, then save:

   ```yaml
   - name: Blue Iris
     group: Home
     preset: blueiris
     url: "http://192.168.0.30:81"
     username: "${BLUEIRIS_USER}"
     password: "${BLUEIRIS_PASSWORD}"
   ```

   Use the PC's own address here, not an address that goes through a reverse proxy with its own login.
6. **Check it.** Open the item on the dashboard and press **Re-check this item**. It should show the
   installed version, such as 6.1.9.3, and the latest one from the vendor's change log.

"Blue Iris refused the login" means the name or password does not match the user from step 2. "Not a
Blue Iris web server" means the address or port is wrong.

To undo all of this, delete the user in Blue Iris and the two secrets.

Do not point SSH items at a host until its account exists: repeated failed logins can trip
sshguard (pfSense) or auto-block (Synology) against its address.

## Splitting the config into several files

A long `items:` list can be split up. Every `*.yaml` file in an `items` folder next to `config.yaml`
(`config/items/*.yaml`) is read as more of that list, written the same way:

```yaml
# config/items/media.yaml
- {name: Plex, group: Media, preset: plex, url: "http://192.168.0.30:32400", token: "${PLEX_TOKEN}"}
- name: Jellyfin
  group: Media
  preset: docker
  host: 192.168.0.20
  container: jellyfin
```

Items from `config.yaml` come first, then each file's in file name order. On the dashboard every group is
kept together, whichever files its items are in, and groups appear in the order they are first met. To choose
that order yourself, list the groups in `config.yaml`:

```yaml
settings:
  groups: [Network, Hosts, Home, Media]
```

A group that is not in the list follows the listed ones, and the order of items inside a group is the order
they were read in. To choose that as well, give a group the names of its items:

```yaml
settings:
  groups:
    - Network: [pfSense, Pi-hole 1, Pi-hole 2]
    - Hosts: [Proxmox 1, Proxmox 2]
    - Home
    - Media
```

You do not have to write this by hand. Open **Reorder dashboard** under your name in the menu and move groups
and items up and down with the arrows. Nothing is written until you save.

- **Save for me** keeps the order for you alone. Any signed-in user can do this, viewers included. It is
  stored in `data/users/<name>.yaml`, which WOOD writes and you do not edit. From then on you see your own
  order, whatever `settings.groups` says. **Reset to the default order** goes back.
- **Save as the default for everyone** is for admins. It rewrites only the `groups:` block in `config.yaml`:
  every other line and comment stays as it was.

A group or item added later shows at the end of an order of your own. The digest, notifications and API keys
always follow the default order. With login switched off there are no users, so the one Save button sets the
default.

In the same place a signed-in user can press **Hide from my view** on a group they do not look after, then
Save for me. The group leaves their list and the numbers at the top, and nobody else's. This is a filter, not
a lock:

- a line above the list always says how many items are hidden, in which groups, and whether any of them has
  known CVEs, with a **Show all** button beside it;
- a hidden item can still be opened by its link, and still appears in the digest and notifications;
- it is the user's own choice, saved with their order in `data/users/<name>.yaml`.

It does not stop a user from seeing anything. WOOD has no per-user restrictions.

An item the list does not name comes after the named ones, so a new item appears at the end of its group
until you place it. The list only sets the order: which group an item belongs to is still its own `group:`,
and a name that matches no item in that group is ignored. `settings:` and `ssh:` stay in
`config.yaml`, which no longer needs an `items:` list of its own. Presets and `${NAME}` secrets work in these
files as they do in `config.yaml`, and they can be created and edited under **Settings > Configuration**.

## Presets

A preset is a named recipe for one product: how to read its installed version, where to find the latest
release, and which CVE feed matches it. The built-in ones are the YAML files in [`presets/`](presets):

`plex` `homeassistant` `frigate` `unifi` `openwebui` `ollama` `npm` `mealie` (HTTP) ·
`blueiris` (its own web login) ·
`pihole` `proxmox` `pfsense` `pfsense-plus` `dsm` `php` `nginx` `ubuntu` (SSH) · `docker` (any container) · `manual` ·
`ha-update` `ha-device` (from Home Assistant) ·
`proxmox-probe` `pihole-probe` `pihole-docker-probe` `frigate-probe` `ubuntu-probe` (through the host scripts).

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
        {type: ssh, host: ..., command: ..., regex: ..., user: ...}   # user is optional
        {type: docker, host: ..., container: ...}        {type: manual}
        {type: blueiris, url: ..., username: ..., password: ...}
latest: {type: github_release, repo: owner/name}         {type: github_tags, repo: ...}
        {type: endoflife, product: php}                  # latest within the installed branch + EOL date
        {type: http, url: ..., json: ..., date_json: ...}
        {type: ssh, host: ..., command: ..., regex: ..., uptodate_regex: ...}
        {type: fixed, version: "1.2.3"}
cve:    "cpe:2.3:a:vendor:product:{version}:*:*:*:*:*:*:*"       # NVD
        [{nvd: "cpe:..."}, {osv: {ecosystem: PyPI, name: package}}]
eol:    {product: proxmox-ve}                             # endoflife.date slug
```

**Itself** - the example config starts with `{name: "What's Out of Date", preset: self}`, which needs no
setup: the app reads its own build, Python, OpenSSL, base OS and libraries from inside its container. The app
is compared by commit with the `main` branch; each library is compared with PyPI and checked against OSV.dev.
Any installed Python package can be added to its `components` by name.

**Components** - what each item is built on. Add `components: [php, nginx, os]` to an item that has a `host`.
Each entry becomes a child item whose version is read where the application runs, then checked for the latest
release in its branch, end of life and CVEs. Where that is depends on the item:

| The item has | The command runs |
|---|---|
| `host` | on that host, over SSH |
| `host` + `container` | in that Docker container (`docker exec`; set `docker: "sudo -n /usr/bin/docker"` if the SSH user needs sudo) |
| `host` + `ctid` (+ `container`) | in that LXC on a Proxmox node, and in the Docker container inside it, through the node's `wood-probe` |

On a host marked `probe: true` (see above) the first two go through its probe script instead of a shell.
Names: `php nginx openresty node python openssl java mongodb mariadb postgres`,
plus `os` (the image's base OS) and `host-os` (the host or LXC itself). The Components filter on the dashboard groups them by
technology, which answers "what uses PHP?". Component CVEs only reach the Homer card when critical or known to be
exploited, and new component releases never notify, because the fix is a newer image from the maintainer.
Use `{name: python, cve: false}` where a distribution patches a package without changing its version
(Debian's Python and OpenSSL): matching CVEs by version number there produces false alarms.

**Maintenance mode** - besides supported and end of life (red), an item or component can be in maintenance
mode (purple): normal support has ended, but free security fixes still arrive until the date shown. It is
something to keep an eye on, not a fault, so it does not count as needing attention or as a component at
risk. It comes from two places:

- endoflife.date, when a release is past its end of active support but not yet end of life (Debian 12 until
  mid-2028, for example). Paid extended support does not count.
- the distribution, for `openssl` and `python` only. When upstream has ended a branch (OpenSSL 3.0), the
  `origin` probe asks which package the binary came from. A Debian package whose revision names its release
  (`3.0.22-1~deb12u2`), or an Ubuntu package on Ubuntu, is in maintenance mode for as long as that distro
  release gets security fixes. The release is read from the package, not from the image's os-release, and
  anything else (a binary built by hand, Alpine, a third-party repository) stays end of life. Other
  components are never asked: a distro does not promise security fixes for every package it ships.

**Update the host scripts for this.** On hosts that use the locked-down probe, the `origin` check needs
the current `host-scripts/wood-probe` or `wood-host-probe` installed on each probed host (`wood-gate` is
unchanged). Until then nothing breaks: those components simply stay "End of life". Hosts reached with a
normal shell need nothing. CVE matching is unaffected by maintenance mode: no CVE is hidden because of it.

**Home Assistant as a source** - `preset: ha-update` with `entity: update.something` reads the installed and
latest version from one of Home Assistant's update entities; `preset: ha-device` reads the `sw_version` of the
device an entity belongs to (needs an admin token). Both use the Home Assistant url and token from `settings`.
Some integrations only read a device's version when they load. With `reload_when_outdated: true` on the detect
block, What's Out of Date reloads the integration when the item looks out of date and
reads the version again: at most once a day on scheduled checks, and always on a manual re-check. A reload
briefly resets that integration's entities.

Dismissing a false match: open the item, press **Ignore** on the CVE and give a reason. The CVE stays visible
in the item's panel, marked Ignored, but leaves the counts, the Homer card and notifications. **Remove ignore**
undoes it. Both need an admin account.

Ignores made with the button are kept in `config/ignores.yaml`, by item id. WOOD rewrites that file, so do
not keep comments in it. You can still write an ignore by hand on the item instead, as
`ignore_cves: [{id: CVE-2020-5742, reason: "why"}]`; the two are combined. Remove ignore also works on a
hand-written one when it sits on a line of its own: that line is deleted, the file is otherwise left as it
was, and the old version is kept in `data/config-backups`. Renaming an item changes its id, so its ignores
in `ignores.yaml` stop applying; Settings > Configuration says so under "Worth tidying up".

An ignore is written for one version's problem. Once an update fixes it, the CVE stops matching and the entry
does nothing. The item's panel then shows it as "Ignore no longer needed" with a Remove ignore button, and
Settings > Configuration lists it under "Worth tidying up". This is only said after a CVE lookup has succeeded
for the version that is installed now.

Finding the right CPE for something new: `GET /api/cpe-search?q=frigate` lists vendor:product pairs from NVD.

## Integrations

**Homer** - What's Out of Date answers like What's Up Docker, so Homer's built-in card works. The card cannot sign in,
so it needs `WOOD_PUBLIC_STATUS=true` (see Login):

```yaml
- name: "What's Out of Date"
  type: "WUD"
  logo: "https://wood.example.com/badge.svg"   # live badge: "2 exploited" / "5 CVEs" / "3 updates" / "up to date"
  url: "https://wood.example.com"
```

**ntfy and webhooks** - set `NTFY_URL` (the topic address) or `WEBHOOK_URL` in `.env`; the `ntfy` and `webhook`
blocks in the example config are already wired to them. Each takes its own `events` filter (`kev`, `critical`,
`high`, `cve`, `release`, `updated`, `eol`, `maintenance`) and an optional `digest` time. `maintenance` is sent once
when something you track moves from supported into maintenance mode, and only where it is listed. A webhook's `format` is `json`
(`{title, message, url, priority}`, which Gotify accepts as it is), `discord` or `slack` (also Mattermost and
Rocket.Chat). `webhook` and `ntfy` can each be a list to send to several places. Notifications about CVEs known
to be exploited go out at the highest priority.

**Home Assistant** - pushes use the `notify.*` service named in the config. For a sensor as well, create a
viewer API key under Settings > API keys:

```yaml
rest:
  - resource: http://wood.lan:8099/api/summary
    headers:
      Authorization: "Bearer wood_..."
    scan_interval: 900
    sensor:
      - {name: "What's Out of Date updates", value_template: "{{ value_json.outdated }}"}
      - {name: "What's Out of Date exploited CVEs", value_template: "{{ value_json.kev }}"}
```

**Test the channels** (admin): `curl -u admin -X POST http://wood.lan:8099/api/test/ntfy` (or `webhook`, `home_assistant`, `email`, `digest`).

## E-mail

E-mail is set up under `settings: notify: email:` in the configuration. `to` is who receives it (one address
or a list), `digest` is when the summary goes out, and `immediate` lists the events mailed straight away.
**Settings > E-mail** shows how mail is being sent and has a **Send a test e-mail** button and a **Send the
digest now** button.

**Each person's own e-mail.** `to` is a shared address: it is sent everything, drawn in the theme set for
everyone. A user can be sent their own as well. Under **Settings > Users**, press **Edit** beside a user, give
them an e-mail address, and tick the digest, alerts, or both. Theirs shows the dashboard as they see it: in
their order, without the groups they chose to hide, with the numbers for what they see, and in the theme they
chose. Alerts are the kinds listed in `immediate`, less anything in a group they hid. Someone who is sent their
own copy is left off the shared one, and `to` can be left out altogether if everyone is sent their own.

Hiding a group is a choice a user makes for their own view, not a restriction: it keeps things out of their
mail, and they can show the group again whenever they like.

Who receives the mail makes no difference to the setup: any of these can send to a Gmail, Outlook or other
address. What differs is the account the mail is sent **from**.

**Your own domain or mail provider** - a mail server with a user name and password. This also covers mail
delivery services (Amazon SES, Brevo, Mailgun, SendGrid and the like) and providers that give an app password
(Fastmail, iCloud, Yahoo): use the server name, user name and password they give you.

```yaml
email:
  host: mail.example.com
  port: 587                      # 587 starts encryption after connecting; 465 is encrypted from the start
  username: ${SMTP_USER}
  password: ${SMTP_PASSWORD}
  from: wood@example.com         # left out: the user name is used
  to: you@example.com
```

**Gmail** - the same, with `host: smtp.gmail.com`, your address as `username`, and an app password as the
password. Google gives an app password under Security > 2-Step Verification > App passwords, and only once
2-Step Verification is on. Your ordinary Google password is refused.

**A mail relay on your own network** (Postfix, sendmail, a relay container) - name the relay and leave out
`username` and `password` when it accepts mail from your network without them. `host` is the relay's address
as the container sees it; `localhost` there is the container itself, not the Docker host.

```yaml
email:
  host: relay.example.lan
  port: 25
  from: wood@example.lan
  to: you@example.com
```

**A Microsoft account** (outlook.com, hotmail.com, live.com, or a work or school account) - see below.

### Sending from a Microsoft account

Microsoft no longer lets a program log in to these mailboxes with a user name and password, and an app
password does not get round it. Instead you sign in once on Microsoft's own page and approve What's Out of Date
to send mail as you. It is given permission to send only; it cannot read your mail, and it never sees your
password. Messages go to Microsoft's mail service over HTTPS (port 443), not to a mail server, so the
container needs to reach `login.microsoftonline.com` and `graph.microsoft.com`.

Microsoft wants every such program to be registered with it. You register your own copy, once, free:

1. Open the [Microsoft Entra admin centre](https://entra.microsoft.com) and go to **App registrations** >
   **New registration**. If it says you need a directory first, create a free Azure account with the same
   Microsoft account and come back.
2. Give it any name, such as `WOOD mail`. Under **Supported account types** choose **Any Entra ID Tenant +
   Personal Microsoft accounts**. Leave **Redirect URI** empty. Register.
3. On the page that opens, copy the **Application (client) ID**.
4. Go to **Authentication**, open its **Settings** tab, switch **Allow public client flows** on, and save.

Nothing needs adding under **API permissions**, and there is no need to press **Grant admin consent**: the
one permission, to send mail, is asked for when you sign in.

There is no secret or password to create. Then in the configuration:

```yaml
email:
  via: microsoft
  client_id: 00000000-0000-0000-0000-000000000000    # the Application (client) ID from step 3
  to: you@example.com
```

Save it, open **Settings > E-mail**, and press **Sign in with Microsoft**. The page shows a short code and a
link to Microsoft's sign-in page. Enter the code there, sign in with the account the mail should come from,
and approve. The settings page notices when you are done. Press **Send a test e-mail** and check that it
arrives; Microsoft accepting a message is not yet the same as delivering it.

Good to know:

- The mail always comes from the account that signed in. `from` is not used.
- What is kept is a renewal token, in `data/mail-microsoft.json`, readable only by the container. It is never
  sent to a browser. **Sign out** on the same page deletes it.
- The sign-in renews itself each time mail is sent, and once a week when nothing is. Microsoft ends a
  sign-in that goes unused for about 90 days, and when the account's password changes; the page then says to
  sign in again.
- If you chose "Personal accounts only" in step 2, add `tenant: consumers`. For a work or school
  account in one organisation only, `tenant:` is that organisation's directory ID or domain, and its
  administrator may have to approve the app first.
- Each message is also saved in that account's Sent Items folder.

## API

Everything the dashboard does goes through the API, so a script or an agent with an API key can do the same.

Read (viewer): `GET /api/items` · `GET /api/items/{id}` · `GET /api/events` · `GET /api/summary` ·
`GET /api/cpe-search?q=` · `GET /api/me` · `GET /badge.svg`

Start checks (viewer): `POST /api/check` · `POST /api/items/{id}/check`

Change things (admin): `POST /api/items/{id}/manual {"version": "..."}` · `POST /api/test/{channel}` ·
`GET /api/config` · `GET /api/config/file?name=` · `POST /api/config/validate {"name", "text"}` ·
`PUT /api/config/file {"name", "text"}` · `PUT /api/config/order {"groups": [{"group", "items": [ids]}]}` · `GET /api/secrets` · `PUT /api/secrets/{NAME} {"value"}` ·
`GET|POST /api/users` · `PATCH|DELETE /api/users/{name}` · `GET|POST /api/keys` · `DELETE /api/keys/{id}`

## Reading the CVE column honestly

- "None known" means NVD/OSV list nothing for that vendor:product at that version. It is only as good as the
  CPE name. Open an item to see which source it used; if a product you know has CVEs always shows none,
  check its CPE with `/api/cpe-search`.
- NVD analysis can lag a disclosure by days. The latest-version column is the faster signal for a fresh fix.
- CVEs in bundled components (the PHP or nginx inside an appliance) are not attributed to the appliance.
  Track the component as its own item where it matters.
- **Packages from a Linux distribution look worse than they are.** Ubuntu, Debian and others fix security
  bugs in the Python, OpenSSL, nginx or PHP they package without changing the upstream version number. A host
  tool can therefore show as several patch releases behind, with CVEs listed against it, when the distribution
  has already fixed them. On Ubuntu, WOOD asks the distribution itself (see the next point). Elsewhere, trust
  the distribution's own updates (`apt list --upgradable`) over this
  column, and set `{name: python, cve: false}` on the component to stop the false alarms. The end-of-life date
  is still worth watching: it is the upstream project's, and the distribution's support for its own package
  ends with the OS release. Tools inside official container images (`python:3.13`, `node:22`) are upstream
  builds, so their versions and CVEs can be taken at face value.
- **"Affects this computer": what Ubuntu says about its own package.** For OpenSSL, Python, nginx, PHP,
  Node.js and Java installed on an Ubuntu host (or in an Ubuntu LXC) from Ubuntu's own archive, WOOD also
  asks the host which CVEs Ubuntu still counts as open in that package. The item's panel then shows two
  lists. **Affects this computer** holds the ones Ubuntu lists, most serious first, each saying whether a
  fix is waiting to be installed, needs Ubuntu Pro, or has not been released. **Does not affect this
  computer, according to Ubuntu** holds the rest of what was matched on the version number; it is closed
  until you open it and nothing is ever left out of it. Ubuntu's own priority is shown beside the usual
  score, and the two can differ.
  - **Such a component goes by Ubuntu, not by the project's own releases.** Its count on the dashboard is
    Ubuntu's, with the number matched on the version beside it. "Latest" is the newest package Ubuntu
    offers, and the project's own newest version is shown as information only. Its status is one of
    **Update available** (Ubuntu offers a newer package), **Fix needs Ubuntu Pro**, **Waiting on Ubuntu**
    (open CVEs, no fix released yet) or **Up to date**.
  - **Waiting on Ubuntu is not "needs attention".** There is nothing to install. The CVEs are still
    counted and listed. An update to install, a fix that needs Ubuntu Pro, or a CVE known to be exploited
    does put the item under Needs attention.
  - It needs the `pro` command (the `ubuntu-pro-client` package, installed by default). No Ubuntu Pro
    subscription and no root are needed. The host packs the list and WOOD reads it; it is asked once per
    host per check, at most as often as `cve_interval_hours`.
  - A program you built yourself, or installed from another repository, gets one list as before: Ubuntu
    says nothing about it. So do programs inside Docker containers, and hosts of other distributions.
  - If the question fails, the panel says so and shows the version-matched list alone. A failed question
    is never shown as "nothing open".
  - **Update the host scripts for this.** On hosts that use the locked-down probe, it is a new question,
    `distro-cves`. Until the scripts on a host are updated, its panel says the probe script is older than
    this check.
  - **Alerts go by Ubuntu's list too.** For such a component you are told when Ubuntu newly counts a CVE
    as open, when a fix can be installed or needs Ubuntu Pro (a `release` event), and when a CVE starts
    being exploited. A CVE that stays open with no fix is not sent again, and what Ubuntu has already
    fixed in its package sends nothing. If the host cannot be asked, alerts fall back to the
    version-matched list for CVEs it has not seen before, and do not send everything it kept quiet about.
- A CVE can match the version and still not apply, because NVD matches on product and version only. For
  example, the app's own Python component ships with CVE-2026-3087 ignored (at the time of writing): it
  affects Python on Windows only, and the container runs Linux. Dismiss a case like this with the Ignore
  button in the item's panel, giving a reason. It stays visible in the item's panel, marked Ignored, and an ignore applies
  to that one item only: the same CVE is still reported for anything else you track.
- **"Not installed" and "Check failed".** A component you listed that is not on that host or in that
  container shows as Not installed: it has no version, so there is nothing to compare or look up. If that
  is right, an admin can press **Remove this component** in its panel. That takes it off the item's
  `components` list in the configuration file, after asking you to confirm the item still works without
  it; nothing else in the file changes and its version history is kept. The button is only there for a
  component that is not installed: one that is installed is taken off by hand, and so is one that comes
  from a preset or is written in a way that cannot be changed safely. Check failed means the last read did not work (a
  stopped container, for example); the version beside it is from the last read that did.
- **"CVE coverage unavailable" means not checked, not clean.** The item has no `cve:` setting, so nothing
  says where to look it up. Mealie and Blue Iris are examples. Operating systems (Ubuntu, Debian, Proxmox)
  are left out on purpose: a release number such as 24.04 does not say which packages are patched, so a
  lookup would list every CVE ever filed against the release. For those, the support dates are what is
  tracked. Containers tracked by digest show "needs a version tag" instead.

## Configuration mistakes

`config.yaml` and your preset files are checked every time they are read. A mistake shows as a banner on the
dashboard that names the item and the field, for example `item 'Plex': needs url set on the item` or
`unknown preset 'plexx' (did you mean 'plex'?)`, and the last good configuration stays in use until it is fixed.

## Development

```bash
pip install -r requirements.txt pytest httpx
python -m pytest
```

The tests cover config loading and validation, presets, where component commands run, Docker image detection,
the notification channels, the login, roles, API keys and the settings page. None of them need a network or a real host.

## Setting up a host from the server

A host can fetch everything it needs from your own What's Out of Date server, so it does not need the
internet or a copy of this repository. **Settings > SSH keys** shows the two lines to
run as root on the host, already filled in with your server's address:

```sh
curl -f -sS -O http://192.168.0.10:8099/install/wood-setup.sh
sh wood-setup.sh http://192.168.0.10:8099
```

`wood-setup.sh` downloads the server's public key and the install files into `/root/wood-setup`, then runs
`install-proxmox-node.sh` on a Proxmox node, or `install-linux-host.sh` on Debian, Ubuntu, Mint, Fedora and
their relatives. On anything else it stops without changing anything. It asks which user name to use: press
Enter for `wood`, or type a name such as `wood-dev` for a second copy. A name given after the address skips
the question. Like the install scripts it is one command per line with a comment above each, and the card
has a link to read it first.

Good to know:

- **The files under `/install/` need no login**, so that `curl` on a host can fetch them. They are the
  scripts from this repository and the server's public key, which is made to be given out. Nothing else is
  served there, and the rest of the server still needs a login.
- **The host trusts your server at that moment.** The script runs as root, so use an address only you
  control. Over plain `http://` someone on the same network could alter the download; if your server has an
  `https://` address, use that one.
- **A server installed from a release before this one** has no `/install/` files until it is updated.

## The SSH key

Items read over SSH log in with one key. Create it under **Settings > SSH keys**; the
card shows the public line to put on each host. The private half is saved in `config/ssh/` and is never
shown. The install scripts in `host-scripts/` expect that public line in a file named `id_ed25519.pub`:
paste the line from the card into a file of that name. A key made earlier with `ssh-keygen` as
`config/ssh/id_ed25519` keeps working and needs no change.

**Replacing the key** does not interrupt anything:

1. Press **Replace this key**. A new key is made. The old one is kept beside it and still works.
2. Put the new public line on each host, the same way as the first time.
3. Each host is tried with the new key first and the old key second. The card lists every host and which
   key it accepts, and the dashboard marks the items on a host that still needs the old key with
   **Old SSH key**.
4. When no host needs the old key any more, WOOD deletes it at the end of a check.

A host that has not answered since the replacement counts as still needing the old key, so a host that is
switched off does not lose access. A host known to need the old key is offered the new one every 30
minutes, not at every check, because each refused key is a failed login in that host's log. **Check the
hosts now** offers it at once. **Delete the old key now** ends the overlap early; hosts without the new key
then stop being readable until they get it.

The card also shows each host's SSH server version and the key exchange the last connection used.
`mlkem768x25519-sha256` is the post-quantum hybrid, used with OpenSSH 10.0 or later.

A host with its own `key_file` under `ssh.hosts` is left out of a replacement.

## Themes

A theme sets the colours of the pages and nothing else. Twenty-two come with What's Out of Date, each as a
light and a dark one: Default, Solarized, High Contrast, two colour-blind friendly sets (red-green and
blue-yellow), Blue, Green, Red, Purple, Amber and Octarine. **Theme**, under your name in the menu, shows
them on a roller, with a picture of your own dashboard in the theme the roller is on. Nothing changes
until you press **Use this theme**. The search box narrows the roller: typing `octarine` leaves Light
Octarine and Dark Octarine.

- **The default for everyone** is set by an admin. On the Theme page, roll to a theme and press **Make it
  the default for everyone**. That writes one line in `config.yaml`, which you can also write yourself,
  by name or by file name:

  ```yaml
  settings:
    theme: Dark Red
  ```

  It is what the login page shows, and what anyone who has not chosen gets. Without it, the pages are
  light or dark to match the device, as they always were.
- **Your own choice** is made on the Theme page and applies while you are signed in. It is kept in
  `data/users/<name>.yaml`. With the login switched off there are no personal themes, only the default.

**A theme of your own** is a file in `config/themes/`. Under **Settings > Configuration**, **New theme
file** makes one, either as a copy of the default light theme or from a theme file on your computer,
and lets you give it a name of its own. An uploaded file is checked like any other theme: it must be
text of at most 16 KB holding a name, a mode and colours, and nothing else is accepted.

```yaml
# config/themes/my-theme.yaml
name: "My theme"
mode: dark            # light or dark: tells the browser how to draw scroll bars and form fields
colors:
  bg:     "#12151b"   # the page behind everything
  panel:  "#1a1f28"   # cards, tables and the menu
  line:   "#2a313d"   # borders and dividing lines
  text:   "#e6e9ef"   # ordinary text
  muted:  "#8b95a7"   # less important text
  chip:   "#242b36"   # the background of a status pill
  accent: "#e6e9ef"   # the main button and the selected menu entry
  ok:     "#4cc38a"   # up to date, supported
  info:   "#6ea8f7"   # an update is available
  warn:   "#e5a04a"   # worth a look
  bad:    "#f0776c"   # end of life, CVEs, errors
  maint:  "#b794f6"   # maintenance mode
```

- **Put each colour in quotes.** Without them, YAML reads everything after the `#` as a comment.
- **A colour you leave out** comes from the default theme of the same mode.
- **Nothing says two colours must differ.** If maintenance mode is as good as fine to you, give them the
  same colour. Only the themes that come with What's Out of Date are held to colours that can be told
  apart and read.
- **A file with the name of one that came with What's Out of Date** replaces it.
- **A file that cannot be used** is left out and named under "Worth tidying up"; the pages keep working.

**Each user who is not an admin gets a theme file of their own**, `config/themes/<user name>.yaml`, made
when the user is added (and at start-up for users who were there before). It starts as a copy of the
default light theme and is never overwritten. Once it has been changed, everyone can pick it. An admin
needs no such file, because an admin can add a theme under any name.

**Changing a theme's colours.** On the Theme page, roll to a theme you may change and press **Change its
colours**. Each colour has a picker and a text field, and the picture of your dashboard follows every
change; nothing is kept until you press **Save**. "Take the colours of" starts you from any other theme.
A colour that will be hard to read is pointed out, but nothing stops you from saving it. A user may
change their own theme only. An admin may change any theme that is a file in `config/themes/`. The
themes that come with What's Out of Date cannot be changed: download one and add it as a new theme
file to change a copy.

**Going back.** Every save keeps the theme as it was before, in `data/config-backups`, where the earlier
versions of every config file go. In the editor, "or an earlier version" lists them by the time they
were replaced; choose one to see it in the picture, and press **Save** to make it the theme again. Ten
are kept for each theme. When the list is full you are asked before a save deletes the oldest. To keep
more or fewer, from 1 to 20:

```yaml
settings:
  theme_versions: 5
```

Deleting a theme file deletes its earlier versions too.

**Sharing a theme.** Every theme on the Theme page has a **Download** link that gives you its YAML file.
To keep a user's theme under a name of its own, download it and add it with **New theme file**, which
asks for the new name. To offer a theme for inclusion, send that file.

## Styles

A style sets how big the text is, how much room there is around rows, cards and menu entries, and the
font. It is chosen apart from the theme, so any colours go with any style. Nine come with What's Out of
Date:

| Style | Text | Spacing | Font |
|---|---|---|---|
| Normal | 100% | 100% | the device's own |
| Compact | 100% | 60% | the device's own |
| Dense | 90% | 55% | the device's own |
| Roomy | 100% | 140% | the device's own |
| Large text | 115% | 105% | the device's own |
| Extra large text | 135% | 110% | the device's own |
| Easy reading | 115% | 125% | wide, open letters |
| Serif | 100% | 100% | a book font |
| Terminal | 95% | 75% | every letter the same width |

**Theme**, under your name in the menu, lists them under **Choose a style**. Picking one shows it in the
picture of your dashboard. Nothing changes until you press **Use this style**. Your choice is kept with
your account and follows you to any device you sign in on.

An admin can press **Make it the default for everyone**, which writes one line to `config.yaml`. The
login page, and everyone who has not chosen a style of their own, then get it:

```yaml
settings:
  style: Compact
```

### Your own style

Under **Settings > Configuration**, add a file named `styles/<name>.yaml`:

```yaml
name: "Wall display"
text: 125        # how big the text is, as a percentage of the normal size (80 to 150)
spacing: 70      # room around rows, cards and menu entries, as a percentage (50 to 175)
font: system     # system, readable, serif or mono
```

Only `name` is needed; a setting you leave out stays normal. A style file holds these four settings
and nothing else. The fonts are ones the device already has: nothing is downloaded, and a style cannot
name a font of its own. A file with a mistake in it is left out and named on the Configuration page; it
never stops the pages from loading.

## Roadmap

What is planned and what might come later is in [ROADMAP.md](ROADMAP.md), together with the design choices
already made. Released changes are in [CHANGELOG.md](CHANGELOG.md).

## Licence

MIT. See [LICENSE](LICENSE).
