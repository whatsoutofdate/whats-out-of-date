# Changelog

Notable changes in each release. Versions below 1.0 may change settings or file layouts between releases;
this file says so when they do.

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
