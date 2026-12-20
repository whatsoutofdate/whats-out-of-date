"""Built-in recipes. An item with `preset: plex` starts from PRESETS['plex'];
any key set on the item itself (detect/latest/cve/eol) replaces the preset's.

Placeholders filled from the item: {url} {host} {token} {container} {docker}.
{version} inside a CPE is filled at lookup time with the installed version.
"""

GH = "github_release"

PRESETS = {
    "plex": {
        "detect": {"type": "http", "url": "{url}/identity", "regex": r'<MediaContainer[^>]*\sversion="([^"]+)"'},
        "latest": {"type": "http", "url": "https://plex.tv/api/downloads/5.json",
                   "json": "computer.Linux.version", "date_json": "computer.Linux.release_date",
                   "link": "https://www.plex.tv/media-server-downloads/"},
        "cve": [{"nvd": "cpe:2.3:a:plex:media_server:{version}:*:*:*:*:*:*:*"}],
    },
    "homeassistant": {
        "detect": {"type": "http", "url": "{url}/api/config", "json": "version",
                   "headers": {"Authorization": "Bearer {token}"}},
        "latest": {"type": GH, "repo": "home-assistant/core"},
        "cve": [{"nvd": "cpe:2.3:a:home-assistant:home-assistant:{version}:*:*:*:*:*:*:*"},
                {"osv": {"ecosystem": "PyPI", "name": "homeassistant"}}],
    },
    "frigate": {
        "detect": {"type": "http", "url": "{url}/api/version", "regex": r"([\d.]+)"},
        "latest": {"type": GH, "repo": "blakeblackshear/frigate"},
        "cve": [{"nvd": "cpe:2.3:a:frigate:frigate:{version}:*:*:*:*:*:*:*"}],
    },
    "unifi": {
        "detect": {"type": "http", "url": "{url}/status", "json": "meta.server_version"},
        "latest": {"type": "http",
                   "url": "https://fw-update.ubnt.com/api/firmware-latest?filter=eq~~product~~unifi-controller"
                          "&filter=eq~~channel~~release",
                   "json": "_embedded.firmware[platform=debian].version",
                   "date_json": "_embedded.firmware[platform=debian].created",
                   "link": "https://community.ui.com/releases"},
        "cve": [{"nvd": "cpe:2.3:a:ui:unifi_network_application:{version}:*:*:*:*:*:*:*"}],
    },
    "openwebui": {
        "detect": {"type": "http", "url": "{url}/api/version", "json": "version"},
        "latest": {"type": GH, "repo": "open-webui/open-webui"},
        "cve": [{"osv": {"ecosystem": "PyPI", "name": "open-webui"}},
                {"nvd": "cpe:2.3:a:openwebui:open_webui:{version}:*:*:*:*:*:*:*"}],
    },
    "ollama": {
        "detect": {"type": "http", "url": "{url}/api/version", "json": "version"},
        "latest": {"type": GH, "repo": "ollama/ollama"},
        "cve": [{"nvd": "cpe:2.3:a:ollama:ollama:{version}:*:*:*:*:*:*:*"}],
    },
    "npm": {  # Nginx Proxy Manager
        "detect": {"type": "http", "url": "{url}/api/", "json": "version"},
        "latest": {"type": GH, "repo": "NginxProxyManager/nginx-proxy-manager"},
        "cve": [{"nvd": "cpe:2.3:a:jc21:nginx_proxy_manager:{version}:*:*:*:*:*:*:*"}],
    },
    "mealie": {
        "detect": {"type": "http", "url": "{url}/api/app/about", "json": "version"},
        "latest": {"type": GH, "repo": "mealie-recipes/mealie"},
    },
    "pihole": {
        "detect": {"type": "ssh", "host": "{host}", "command": "pihole -v", "regex": r"Core version is v?([\d.]+)"},
        "latest": {"type": GH, "repo": "pi-hole/pi-hole"},
        "cve": [{"nvd": "cpe:2.3:a:pi-hole:pi-hole:{version}:*:*:*:*:*:*:*"}],
    },
    "proxmox": {
        "detect": {"type": "ssh", "host": "{host}", "command": "pveversion", "regex": r"pve-manager/([\d.]+)"},
        # Ask apt on the node itself: exact patch level from the repo it is subscribed to.
        "latest": {"type": "ssh", "host": "{host}", "command": "apt-cache policy pve-manager",
                   "regex": r"Candidate:\s*([\d.]+)", "link": "https://pve.proxmox.com/wiki/Roadmap"},
        "eol": {"product": "proxmox-ve"},
        "cve": [{"nvd": "cpe:2.3:a:proxmox:virtual_environment:{version}:*:*:*:*:*:*:*"}],
    },
    "pfsense": {
        "detect": {"type": "ssh", "host": "{host}", "command": "cat /etc/version", "regex": r"([\d.]+)"},
        # pfSense's own update check; needs an account allowed to run it (admins group).
        "latest": {"type": "ssh", "host": "{host}", "command": "pfSense-upgrade -c 2>&1",
                   "regex": r"([\d.]+)\S* version of pfSense is available", "uptodate_regex": r"up to date",
                   "link": "https://docs.netgate.com/pfsense/en/latest/releases/"},
        "cve": [{"nvd": "cpe:2.3:a:netgate:pfsense:{version}:*:*:*:*:*:*:*"}],
    },
    "dsm": {  # Synology DiskStation Manager
        "detect": {"type": "ssh", "host": "{host}", "command": "cat /etc.defaults/VERSION",
                   "regex": r'productversion="([\d.]+)"'},
        "cve": [{"nvd": "cpe:2.3:o:synology:diskstation_manager:{version}:*:*:*:*:*:*:*"}],
    },
    "php": {
        "detect": {"type": "ssh", "host": "{host}", "command": "php -v", "regex": r"PHP ([\d.]+)"},
        "latest": {"type": "endoflife", "product": "php"},
        "cve": [{"nvd": "cpe:2.3:a:php:php:{version}:*:*:*:*:*:*:*"}],
    },
    "nginx": {
        "detect": {"type": "ssh", "host": "{host}", "command": "nginx -v 2>&1", "regex": r"nginx/([\d.]+)"},
        "latest": {"type": "endoflife", "product": "nginx"},
        "cve": [{"nvd": "cpe:2.3:a:f5:nginx:{version}:*:*:*:*:*:*:*"}],
    },
    "ubuntu": {
        "detect": {"type": "ssh", "host": "{host}", "command": "cat /etc/os-release",
                   "regex": r'VERSION="([\d.]+)'},
        "latest": {"type": "endoflife", "product": "ubuntu"},
    },
    # Any container: version label / version tag if there is one, otherwise the
    # image digest is compared with the registry (covers images pinned to :latest).
    "docker": {
        "detect": {"type": "docker", "host": "{host}", "container": "{container}", "docker": "{docker}",
                   "ctid": "{ctid}", "version_from": "{version_from}"},
    },
    "manual": {"detect": {"type": "manual"}},
}

# Versions Home Assistant already knows (its update.* entities and device registry). Needs
# settings.notify.home_assistant (or settings.home_assistant) url + token; `entity` names the source.
PRESETS["ha-update"] = {
    "detect": {"type": "ha", "entity": "{entity}"},
    "latest": {"type": "ha", "entity": "{entity}"}}
PRESETS["ha-device"] = {"detect": {"type": "ha", "device_of": "{entity}"}}  # the device's sw_version
PRESETS["pfsense-ha"] = {**PRESETS["ha-update"], "cve": PRESETS["pfsense"]["cve"]}
# Blue Iris: installed version from the Home Assistant integration's server device. Latest comes from the
# change log the app itself links to (a PDF with one "[6.1.9.3] - 2026-12-18" heading per release, newest
# first, which also dates the installed version), falling back to the heading of the vendor's updates page.
_DASH = "[\u2013\u2014-]"
PRESETS["blueiris-ha"] = {"detect": {"type": "ha", "device_of": "{entity}", "reload_when_outdated": True}, "latest": [
    {"type": "http", "url": "https://blueirissoftware.com/changelog6.pdf", "pdf": True,
     "link": "https://blueirissoftware.com/changelog6.pdf",
     "regex": r"\[(\d+\.\d+\.\d+\.\d+)\]\s*" + _DASH + r"\s*\d{4}-\d{2}-\d{2}",
     "date_regex": r"\[\d+\.\d+\.\d+\.\d+\]\s*" + _DASH + r"\s*(\d{4}-\d{2}-\d{2})",
     "version_date_regex": r"\[{version}\]\s*" + _DASH + r"\s*(\d{4}-\d{2}-\d{2})"},
    {"type": "http", "url": "https://blueirissoftware.com/?page_id=344", "link": "https://blueirissoftware.com/?page_id=344",
     "regex": r"Version\s+(\d+\.\d+\.\d+\.\d+)\s*\(", "date_regex": r"Version\s+[\d.]+\s*\(([^)<]+)\)"}]}

# Technologies an item relies on. `components: [php, nginx, os]` on an item (it needs host + ctid, and
# container when the app runs in Docker) adds one tracked child per entry, measured inside the container
# through patchwatch-probe. `os` is the image's base OS, `host-os` the LXC itself.
def _cpe(*pairs):
    return [{"nvd": "cpe:2.3:a:" + p + ":{version}:*:*:*:*:*:*:*"} for p in pairs]


COMPONENTS = {
    "php": {"label": "PHP", "regex": r"PHP ([\d.]+)", "eol": "php", "cve": _cpe("php:php")},
    "nginx": {"label": "nginx", "regex": r"nginx/([\d.]+)", "eol": "nginx", "cve": _cpe("f5:nginx", "nginx:nginx")},
    "openresty": {"label": "OpenResty", "probe": "nginx", "regex": r"openresty/([\d.]+)",
                  "github": "openresty/openresty", "cve": _cpe("openresty:openresty")},
    "node": {"label": "Node.js", "regex": r"v?([\d.]+)", "eol": "nodejs", "cve": _cpe("nodejs:node.js")},
    "python": {"label": "Python", "regex": r"Python ([\d.]+)", "eol": "python", "cve": _cpe("python:python")},
    "openssl": {"label": "OpenSSL", "regex": r"OpenSSL ([\d.]+)", "eol": "openssl", "cve": _cpe("openssl:openssl")},
    "java": {"label": "Java", "regex": r"version .?([\d.]+)", "eol": "eclipse-temurin"},  # no reliable CVE source by build
    "mongodb": {"label": "MongoDB", "regex": r"db version v([\d.]+)", "eol": "mongodb", "cve": _cpe("mongodb:mongodb")},
    "mariadb": {"label": "MariaDB", "regex": r"([\d.]+)-MariaDB", "eol": "mariadb", "cve": _cpe("mariadb:mariadb")},
    "postgres": {"label": "PostgreSQL", "regex": r"PostgreSQL\)? ([\d.]+)", "eol": "postgresql",
                 "cve": _cpe("postgresql:postgresql")},
    "os": {"label": "OS", "os": True},
    "host-os": {"label": "Host OS", "probe": "os", "os": True, "host": True},
}
# /etc/os-release ID -> (display name, endoflife.date product)
OS_PRODUCTS = {"debian": ("Debian", "debian"), "ubuntu": ("Ubuntu", "ubuntu"), "alpine": ("Alpine", "alpine-linux")}

# A plain Linux host (not a Proxmox node) with host-scripts/patchwatch-host-probe as the key's forced command.
PRESETS["ubuntu-probe"] = {"detect": {"type": "ssh", "host": "{host}", "command": "patchwatch-probe os",
                                      "os_release": True}}
# ik_llama.cpp is built from source and has no version numbers: track the build's commit against the
# newest commit upstream and report how many commits behind it is.
PRESETS["ik-llama"] = {
    "detect": {"type": "ssh", "host": "{host}", "command": "patchwatch-probe ik-llama-build",
               "regex": r"version: \d+ \(([0-9a-f]{7,40})\)", "commit": True},
    "latest": {"type": "github_commits", "repo": "ikawrakow/ik_llama.cpp", "branch": "main"}}

# Variants that go through a Proxmox node's patchwatch-probe (see host-scripts/): the SSH key is
# locked to that one command, and nothing is installed inside the containers. `host` is the node,
# `ctid` the container's ID on it.
_VER = r"Core version is v?([\d.]+)"
PRESETS["proxmox-probe"] = {**PRESETS["proxmox"],
    "detect": {"type": "ssh", "host": "{host}", "command": "patchwatch-probe pve-version", "regex": r"pve-manager/([\d.]+)"},
    "latest": {"type": "ssh", "host": "{host}", "command": "patchwatch-probe pve-candidate",
               "regex": r"Candidate:\s*([\d.]+)", "link": "https://pve.proxmox.com/wiki/Roadmap"}}
PRESETS["pihole-probe"] = {**PRESETS["pihole"],
    "detect": {"type": "ssh", "host": "{host}", "command": "patchwatch-probe pihole-version {ctid}", "regex": _VER}}
PRESETS["pihole-docker-probe"] = {**PRESETS["pihole"],
    "detect": {"type": "ssh", "host": "{host}", "command": "patchwatch-probe pihole-docker-version {ctid} {container}",
               "regex": _VER}}
PRESETS["frigate-probe"] = {**PRESETS["frigate"],
    "detect": {"type": "ssh", "host": "{host}", "command": "patchwatch-probe frigate-version {ctid}", "regex": r"([\d.]+)"}}
