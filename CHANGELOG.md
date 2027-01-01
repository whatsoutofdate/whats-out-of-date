# Changelog

Notable changes in each release. Versions below 1.0 may change settings or file layouts between releases;
this file says so when they do.

## Unreleased

- **E-mail from a Microsoft account.** Outlook.com, Hotmail and Live mailboxes, and work or school ones,
  no longer accept a user name and password from a program. With `via: microsoft` under `notify.email`,
  you sign in once on Microsoft's own page from the new **Settings > E-mail** and approve sending only;
  WOOD never sees the password and cannot read the mailbox. It needs an app registration of your own,
  which is free; the README walks through it. Mail servers with a user name and password, Gmail with an
  app password, and a relay on your own network work as before.
- **Settings > E-mail** also shows how mail is being sent, has a button to send a test message, and lists
  the configuration lines for each kind of mail account.
- **What Ubuntu says about its own packages.** Ubuntu fixes security bugs in the OpenSSL, Python, nginx,
  PHP, Node.js and Java it packages without changing the version number, so a list matched on that number
  holds CVEs the package no longer has. For those components on an Ubuntu host or LXC, installed from
  Ubuntu's archive, WOOD now also asks the host which CVEs Ubuntu still counts as open. The item's panel
  shows two lists, "Affects this computer" and "Does not affect this computer, according to Ubuntu"; the
  second is closed until opened and nothing is left out. Each entry in the first says whether a fix is
  waiting, needs Ubuntu Pro, or has not been released, with Ubuntu's own priority beside the score. The
  count on the dashboard is Ubuntu's, with the version-matched number beside it. "Latest" for such a
  component is the newest package Ubuntu offers, and its status is Update available, Fix needs Ubuntu Pro,
  Waiting on Ubuntu or Up to date. Waiting on Ubuntu alone does not put an item under Needs attention; an
  update, a fix that needs Ubuntu Pro or an exploited CVE does. A CVE only Ubuntu lists carries the
  "exploited in the wild" flag like any other.
  Alerts for such a component go by Ubuntu's list too: one when Ubuntu newly counts a CVE as open, one
  when a fix can be installed ("Ubuntu offers openssl ..., which fixes 2 CVEs", sent as a `release`
  event) or needs Ubuntu Pro, and one when a CVE starts being exploited. A CVE that stays open with no fix
  is not repeated, and the CVEs Ubuntu has already fixed in its package no longer send anything. The
  first check after updating sends only what is being exploited, since the rest is already on the
  dashboard. The digest reports these components by Ubuntu's list as well.
- **E-mail looks like the dashboard.** The digest and the alerts sent by e-mail now carry the dashboard's
  tiles, its coloured status labels, and each item with the parts it relies on beneath it, sorted into
  "Needs attention", "Updates available" and "Worth knowing". They are drawn in the theme set for
  everyone (the light default if none is set). "Since the last digest" lists the newest 15 changes and
  counts the rest. A plain-text copy is still sent for mail programs that show no formatting.
- **E-mail for each person.** A user can be given an e-mail address and sent their own digest, their own
  alerts, or both. Theirs shows the dashboard as they see it: in their order, without the groups they hid,
  with the numbers for what they see, and in the theme they chose. Anyone sent their own copy is left off
  the shared one, and the shared address (`notify.email.to`) is now optional.
- **More about each user.** Settings > Users now keeps a first name, surname and e-mail address for each
  user, with an Edit button. An account made before this simply has them empty.
- **CVE numbers in e-mail are links** to the CVE's entry.
- **Send the digest now.** A button on Settings > E-mail sends the digest to the e-mail address straight
  away. It does not touch other channels, and the next scheduled digest still reports everything.
- **A CVE that starts being exploited is announced again.** Until now a CVE sent an alert once, when it
  was first seen; if it was added to the list of CVEs exploited in the wild later, nothing more was sent.
  Now that sends a second alert, marked EXPLOITED, for every item.
  A question that fails is said to have failed, and is never shown as nothing open.
  **Host scripts must be updated on each probed host**: this is a new read-only question, `distro-cves`,
  which takes nothing from the caller. Until then the panel says the host's probe script is older.

## 0.6.0

- **Fixed: a component that is not installed was given a made-up version.** On a host with no Node.js
  the shell's complaint, "wood-probe: 90: node: not found", was read as version 90 and shown as up to
  date. A check now looks at how the command ended before it looks for a version. A program that is not
  there shows as **Not installed**, with no version, no history entry and no CVE check; any other failure
  of a component check is a failed check, shown as **Check failed** beside the last version that was
  really read. Each component's version is also read with a pattern of its own, so a number in some
  other text is never taken for one. **Update the host scripts on each probed host** to get the plain
  "not installed" answer from the host; the fix in the app works with the old scripts too.
- **Remove this component.** A component that shows as Not installed has a button in its panel, for
  admins, that takes it off its item's `components` list in the configuration after a confirmation. Only
  that entry changes. A component that is installed is still removed by hand.
- **Styles**: text size, spacing and font can be changed, apart from the colours. Nine styles come with
  What's Out of Date, from Dense to Extra large text. Each signed-in user picks one under **Theme** in
  the menu, an admin can make one the default for everyone (`settings.style`), and your own go in
  `config/styles/`. With no style chosen the pages look exactly as before.
- **A logo**, drawn in the colours of the theme in use, beside the name in the menu and on the login page.
- An item that is not checked for vulnerabilities now reads "CVE coverage unavailable" instead of "no CVE
  source", and its panel says that this is not the same as having none.

## 0.5.1

- **Blue Iris**: the day the maintenance plan ends is shown, and when Blue Iris itself names a newer
  version than the change log does, that one is used. If the Blue Iris user is an administrator, Blue
  Iris's own update check is asked as well, and the item's panel shows the newest stable release and the
  vendor's news line. The README sets out what a plain user and an administrator
  each get, so you can choose.
- An admin can make a theme the default for everyone with a button on the Theme page, instead of editing
  `config.yaml`.

## 0.5.0

- **Themes**: the colours of the pages can be changed. Twenty-two themes come with What's Out of Date,
  each as a light and a dark one: Default, Solarized, High Contrast, two colour-blind friendly sets, Blue,
  Green, Red, Purple, Amber and Octarine. An admin sets the default for everyone with `settings.theme` in
  `config.yaml`; a signed-in user picks their own under **Theme** in the menu, on a roller that
  shows their own dashboard in each theme before anything changes. A theme
  is a YAML file, so your own go in `config/themes/` (Settings > Configuration has **New theme file**, which can start from an uploaded theme file), and
  every theme can be downloaded to share. Each user who is not an admin gets a theme file of their own,
  `config/themes/<user name>.yaml`, and can change its colours on the Theme page with pickers and a live
  picture; an admin can change any theme added there. Earlier versions of a theme are kept (ten, or
  `settings.theme_versions`) and can be brought back from the editor. With nothing set, the pages look exactly as before.
- Status text is bolder, so its colour is easier to tell on a light background.
- The solid red pill on the dashboard is now readable in dark mode: its text was white on light red.

## 0.4.0

**When you update:** the host scripts on each probed host need updating for the new probes; run the two
lines under Settings > SSH keys on the host. Until then a host keeps working as before.

- **Software built from source, without editing a script**: a host now says where such software is in a
  settings file of its own, `/etc/wood-probe.conf`, one line each: a name, the user to run it as and the
  full path. The new probe `build-version <name>` runs that program with `--version`, never as root, and
  `sudo wood-probe check-settings` on the host checks the file. The install scripts put the file in place
  with everything switched off and never replace it. **If you track ik_llama.cpp:** its two settings used
  to be at the top of the probe script and are lost when the host scripts are updated. Add a line named
  `ik-llama` to the file; the old `ik-llama-build` question still works and reads that line. Host scripts
  must be updated on a host for this to work there.
- **SSH keys has its own page under Settings**, split into the key, setting up a host, and the hosts read
  over SSH. The Settings menu is now Configuration, Secrets, SSH keys, API keys, Users.
- **Set up a host from the server**: the SSH card shows two lines to run on a host. They fetch a small
  script, `wood-setup.sh`, from your own server; it downloads the public key and install files from there,
  picks the Proxmox or the Linux install script, asks for the user name, and runs it. The host needs to
  reach only your server. The files are served without a login under `/install/`: the repository's host
  scripts and the server's public key, nothing else. The Linux install script is now also tested on Fedora.
- **Install scripts take a user name**: `sh install-linux-host.sh wood-dev` (and the Proxmox one) sets up a
  separate user with its own key, for a second copy of What's Out of Date on the same hosts. Without a name
  they behave as before. `uninstall.sh` takes the same name and keeps the shared scripts while another user
  needs them.
- **The SSH key is made and replaced in WOOD**: Settings > SSH keys creates the key, so `ssh-keygen`
  is no longer part of the install. "Replace this key" makes a new key and keeps the old one working. The
  card lists each host and the key it accepts, the dashboard marks items on a host that still needs the old
  key with "Old SSH key", and the old key is deleted when no host needs it. A key made by hand keeps
  working. The card also shows each host's SSH server version and key exchange.
- **Generate a password**: Settings > Secrets and Change password each have a Generate button. It fills the
  field and shows the password until you leave the page, so it can be copied to the other system or to a
  password manager. New users already got a generated password when the field was left empty.
- **Your own dashboard order**: Reorder dashboard has moved from Settings to the menu under your name, and
  any signed-in user can now save an order for themselves with "Save for me". Admins also get "Save as the
  default for everyone", which is what Save did before. A personal order is kept in `data/users/<name>.yaml`
  and can be reset to the default.
- **Hide groups from your own view**: in Reorder dashboard a signed-in user can hide groups they do not look
  after. The list and the numbers then cover what they see, a line above the list says what is hidden, and
  Show all brings everything back. It is a personal filter, not a restriction, and it changes nothing for
  other users, digests or notifications.
- `GET /api/items` now returns a `view` object beside `summary` and `items`, and accepts `?all=1`.
- **Ignore and Remove ignore buttons**: an admin can dismiss a CVE for one item from the item's panel, giving
  a reason, and remove an ignore again. Ignores made this way are kept in a new file, `config/ignores.yaml`,
  by item id. `ignore_cves` written on an item still works and the two are combined. Removing a hand-written
  ignore deletes its line from your file when that can be done without touching anything else; otherwise the
  panel says to edit it by hand.
- **Ignores that are no longer needed**: when a CVE in an item's `ignore_cves` stops matching the installed
  version, the item's panel and its row say so, and Settings > Configuration lists it under "Worth tidying
  up". Nothing is removed for you, and counts and notifications are unchanged.
- **Hints for `settings.groups`**: the same list names an item in a group's order that matches no item (after
  a rename, say), and a group name that differs from the real one only in capitals.

## 0.3.0

- **Blue Iris**: new `blueiris` preset and detect type. The installed version is read from Blue Iris's own
  web server with a limited Blue Iris user, no Home Assistant needed. See "Blue Iris, step by step" in the README.
- **pfSense**: the `pfsense` preset now takes the latest version from Netgate's public release table instead
  of running `pfSense-upgrade -c` on the firewall, so the account no longer needs to be in the admins group
  and its key can be locked to `cat /etc/version`. New `pfsense-plus` preset for pfSense Plus. See "pfSense,
  step by step" in the README.
- **Left-hand menu**: the dashboard and settings share one menu that stays in place while the page scrolls.
  The filters sit under Dashboard, the settings pages under Settings, and on a phone the menu opens from a
  bar at the top.
- **Reorder the dashboard**: under Settings > Reorder dashboard an admin can move groups and items up and down
  and save the result, which rewrites only `settings.groups` in `config.yaml`.
- **Group order**: `settings.groups` lists the groups in the order to show them, and a group can list its
  items in order too (`- Network: [pfSense, Pi-hole]`). A group is now always kept together on the dashboard,
  even when its items are spread over several files.
- **SSH user per item**: an `ssh` detect block, and so an item using the `pfsense` preset, can name its own
  `user:` instead of relying on `ssh.user` or a per-host override.
- **SSH public key on the Settings page**, with a Copy button, so setting up a host no longer means finding
  `id_ed25519.pub` on the server.
- **Install scripts for the probes:** `host-scripts/install-proxmox-node.sh` and `install-linux-host.sh` set up
  the `wood` user, the two scripts, the sudo rule and the restricted key; `uninstall.sh` removes them again.
  They are written to be read before they are run: one command per line, each with a comment.
- **Items folder:** `config/items/*.yaml` holds more of the `items:` list, so a long config can be split into
  several files. They can be created and edited on the settings page.

## 0.2.0

- **Maintenance mode:** a third support state between supported and end of life, shown in purple: normal
  support has ended, but free security fixes still arrive until the date shown. It is read from
  endoflife.date's end of active support, and for OpenSSL and Python from the Debian or Ubuntu package the
  binary came from, so OpenSSL 3.0 on Debian 12 is no longer reported as end of life. The dashboard gains a
  tile and a filter, the digests a section. Maintenance mode never counts as needing attention, and no CVE
  is hidden because of it.
- **Notifications:** a new event name, `maintenance`, sent once when something moves from supported into
  maintenance mode. It is only sent to destinations that list it.
- **Host scripts must be updated on each probed host** (`wood-probe` or `wood-host-probe`; `wood-gate` is
  unchanged) for the package check to work there. Until then those components stay "End of life".
- The database gains three columns on first start; nothing needs doing by hand.
- **Images:** a `dev` image is built from the `dev` branch, for trying changes before they reach `main`. It
  may break.
- **Fixed:** a build that already contains everything on the branch it is compared with is no longer shown
  as commits behind.

## 0.1.0

First public release.

- **Tracking:** installed version, latest release and its date, end-of-life dates, and a history of every
  version change, for anything reachable over HTTP, SSH, Docker or Home Assistant, or entered by hand.
- **CVEs:** matched against the exact installed version from NVD and OSV.dev, with CISA known-exploited
  flags, EPSS scores, whether updating fixes them, and per-item ignores with a reason.
- **Components:** the runtimes and base OS an application relies on (PHP, nginx, Python, OpenSSL and others),
  on a plain host, in a Docker container, or in an LXC on a Proxmox node.
- **Itself:** a fresh install tracks its own build, runtime, OS and libraries with no setup.
- **Presets:** built-in recipes for common self-hosted software, plus your own in `config/presets/`.
- **Locked-down access:** optional probe scripts that limit the SSH key to a fixed list of read-only checks,
  for Proxmox nodes and for Linux and Docker hosts.
- **Notifications:** ntfy, Discord, Slack, Gotify or any webhook, Home Assistant push and e-mail, with
  per-destination event filters and digests.
- **Web interface:** dashboard, sign-in with admin and viewer accounts, API keys, and a settings page with a
  checked YAML editor and web-managed secrets.
- **Login by default:** a generated admin password on first start, a reset command, a lockout for repeated
  wrong guesses, and a trusted-proxy setting for use behind a reverse proxy.
- **Images:** `ghcr.io/whatsoutofdate/whats-out-of-date` for amd64 and arm64.
