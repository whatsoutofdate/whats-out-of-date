"""How a read-only command reaches the place an application runs.

Three ways, chosen from the item and the SSH settings for its host:

  pve-probe   the item has `ctid`: `host` is a Proxmox node whose key is locked to
              host-scripts/wood-probe, which reaches into the LXC with `pct exec`.
  host-probe  `ssh.hosts.<host>.probe: true`: a Linux or Docker host whose key is locked to
              host-scripts/wood-host-probe.
  shell       anything else: the SSH user has a normal shell and the command is run as it is,
              through `docker exec` when the item names a container.

The probe scripts hold the same fixed command list as COMMANDS below, so all three give the same output.
The same goes for the `origin` probe (ORIGIN_SCRIPT), which says which package a component came from,
and the `distro-cves` probe (DISTRO_SCRIPT), which asks the distribution about its own packages.
"""
import re

PROBE = "wood-probe"   # the one command a locked-down SSH key may run; see host-scripts/wood-gate

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
# What each component probe runs; a second entry is tried when the first is not installed.
COMMANDS = {
    "php": ["php -v"],
    "nginx": ["nginx -v"],
    "node": ["node --version"],
    "python": ["python3 --version"],
    "openssl": ["openssl version"],
    "java": ["java -version"],
    "mongodb": ["mongod --version"],
    "mariadb": ["mariadb --version", "mysql --version"],
    "postgres": ["postgres --version", "psql --version"],
    "os": ["cat /etc/os-release"],
}
# Components whose installed package a distro may keep patched after upstream support ends, and the
# binary that stands for each. Deliberately short: a distro does not promise fixes for every package.
ORIGIN_BINARIES = {"openssl": "openssl", "python": "python3"}
# What the origin probe runs, with the binary name as $1: which package owns the binary, and which
# distro this is. Prints KEY=value lines. The probe scripts carry the same text, and it holds no
# single quote, so it can be handed to `sh -c` inside one pair of them.
ORIGIN_SCRIPT = r"""p=$(command -v "$1" 2>/dev/null) && p=$(readlink -f "$p" 2>/dev/null) || p=
pkg=
[ -n "$p" ] && pkg=$(dpkg-query -S "$p" 2>/dev/null | sed -n "1s/: .*//p")
info=
[ -n "$pkg" ] && info=$(dpkg-query -W -f "PACKAGE=\${Package}\nSOURCE=\${source:Package}\nVERSION=\${Version}\n" "$pkg" 2>/dev/null)
if [ -n "$info" ]; then echo PACKAGED=yes; echo "$info"; else echo PACKAGED=no; fi
echo "BINARY=$p"
sed -n -e "s/^ID=/OS_ID=/p" -e "s/^VERSION_ID=/OS_VERSION_ID=/p" /etc/os-release 2>/dev/null
exit 0"""
# Components a distribution may ship as its own package, and the binary that stands for each. For these
# the host is asked what its distribution says about that package: see DISTRO_SCRIPT.
DISTRO_BINARIES = {"openssl": "openssl", "python": "python3", "nginx": "nginx", "php": "php", "node": "node",
                   "java": "java"}
# What the distro-cves probe runs, with no arguments at all: for each binary above, the package that
# owns it, its version, the archive it came from and the newest version that archive offers; then,
# where the distribution has a command that lists the CVEs still open in its own packages, that list.
# The list is large, so it is sent packed (gzip, then base64 on one line) and read by WOOD, not on the
# host. Prints KEY=value lines. The probe scripts carry the same text, and it holds no single quote.
DISTRO_SCRIPT = r"""id=$(sed -n "s/^ID=//p" /etc/os-release 2>/dev/null | tr -d "\"")
echo "OS_ID=$id"
sed -n "s/^VERSION_ID=/OS_VERSION_ID=/p" /etc/os-release 2>/dev/null
for b in openssl python3 nginx php node java; do
p=$(command -v "$b" 2>/dev/null) && p=$(readlink -f "$p" 2>/dev/null) || p=
pkg=
[ -n "$p" ] && pkg=$(dpkg-query -S "$p" 2>/dev/null | sed -n "1s/: .*//p")
ver=
[ -n "$pkg" ] && ver=$(dpkg-query -W -f "\${Version}" "$pkg" 2>/dev/null)
from=
[ -n "$ver" ] && from=$(apt-cache show "$pkg=$ver" 2>/dev/null | sed -n "s/^Origin: //p" | sed -n 1p)
new=
[ -n "$ver" ] && new=$(apt-cache policy "$pkg" 2>/dev/null | sed -n "s/^ *Candidate: //p" | sed -n 1p)
echo "PKG=$b|$pkg|$ver|$from|$new"
done
[ "$id" = ubuntu ] || { echo SCAN=unsupported; exit 0; }
command -v pro >/dev/null 2>&1 || { echo SCAN=no-pro; exit 0; }
echo SCAN=ubuntu-pro
printf DATA=
pro api u.pro.security.cves.v1 2>/dev/null | gzip -c | base64 | tr -d "\n"
echo
exit 0"""
DOCKER_FORMAT = '{{.Config.Image}}|{{.Image}}|{{with .Config.Labels}}{{index . "org.opencontainers.image.version"}}{{end}}'


def mode(host, ctid, ssh_cfg: dict) -> str:
    if str(ctid or "").isdigit():
        return "pve-probe"
    hosts = (ssh_cfg or {}).get("hosts") or {}
    return "host-probe" if (hosts.get(host) or {}).get("probe") else "shell"


def check_name(container) -> str:
    """A container name is put on a command line, so only plain names are accepted."""
    if not NAME.match(str(container)):
        raise ValueError(f"bad container name {container!r}")
    return str(container)


def component_command(probe: str, host, ctid, container, docker, ssh_cfg) -> str:
    """The SSH command that prints one component's version. `container` is a Docker container,
    or empty for the host (or LXC) itself."""
    where = check_name(container) if container else "-"
    how = mode(host, ctid, ssh_cfg)
    if how == "pve-probe":
        return f"wood-probe component {ctid} {where} {probe}"
    if how == "host-probe":
        return f"wood-probe component {where} {probe}"
    prefix = f"{docker or 'docker'} exec {where} " if container else ""
    return " || ".join(prefix + c for c in COMMANDS[probe])


def origin_command(component: str, host, ctid, container, docker, ssh_cfg) -> str:
    """The SSH command that reports which package owns a component's binary (the `origin` probe).
    Only the components in ORIGIN_BINARIES have one."""
    if component not in ORIGIN_BINARIES:
        raise ValueError(f"no origin probe for component {component!r}")
    where = check_name(container) if container else "-"
    how = mode(host, ctid, ssh_cfg)
    if how == "pve-probe":
        return f"wood-probe origin {ctid} {where} {component}"
    if how == "host-probe":
        return f"wood-probe origin {where} {component}"
    prefix = f"{docker or 'docker'} exec {where} " if container else ""
    return f"{prefix}sh -c '{ORIGIN_SCRIPT}' sh {ORIGIN_BINARIES[component]}"


def distro_command(host, ctid, ssh_cfg) -> str:
    """The SSH command that asks a host (or an LXC) what its distribution says about its own packages
    (the `distro-cves` probe). It takes nothing from the caller, and it is not asked of Docker containers."""
    how = mode(host, ctid, ssh_cfg)
    if how == "pve-probe":
        return f"wood-probe distro-cves {ctid}"
    if how == "host-probe":
        return "wood-probe distro-cves"
    return f"sh -c '{DISTRO_SCRIPT}'"


def docker_image_command(host, ctid, container, ssh_cfg):
    """The probe command that describes a container's image in one call, or None in shell mode,
    where the caller runs `docker inspect` itself."""
    how = mode(host, ctid, ssh_cfg)
    if how == "pve-probe":
        return f"wood-probe docker-image {ctid} {check_name(container)}"
    if how == "host-probe":
        return f"wood-probe docker-image {check_name(container)}"
    return None
