#!/bin/sh
# Sets up this host so What's Out of Date can read version numbers from it, in one go.
# It downloads the install files from your own What's Out of Date server, works out which
# install script this host needs, and runs it.
#
# Run it as root, on the host you want checked. Give it the address of your What's Out of
# Date server, the same address you open in a browser:
#
#             sh wood-setup.sh http://192.168.0.10:8099
#
# If you are not logged in as root, put "sudo" in front of that line. The script tells you
# so if you forget.
#
# It asks which user name to use. Press Enter for the usual one, "wood". A second copy of
# What's Out of Date, such as a test copy, should get its own user: type a name made of
# "wood", a dash and a word, such as wood-dev. To skip the question, give the name after
# the address:
#
#             sh wood-setup.sh http://192.168.0.10:8099 wood-dev
#
# What it does:
#   - makes the folder /root/wood-setup and downloads the files into it
#   - on a Proxmox node it runs install-proxmox-node.sh
#   - on Debian, Ubuntu, Mint, Fedora and their relatives it runs install-linux-host.sh
#   - on anything else it stops without changing anything
#
# The install script it runs is the one that changes this host. It says at its top what it
# changes, and it is in /root/wood-setup afterwards for you to read. This host needs to
# reach your What's Out of Date server, and nothing else: it does not use the internet.
#
# Every command is on its own line with a comment above it, so you can read what it does.

# Stop at the first command that fails, and treat a misspelled variable name as a failure.
set -eu

# Take the server's address from the first word typed after the script's name.
server=${1:-}

# Take the user's name from the second word, if one was typed. Otherwise it is empty for now.
user=${2:-}

# Stop if no address was given.
if [ "$server" = "" ]; then
    echo "Give the address of your What's Out of Date server, for example:"
    echo "    sh wood-setup.sh http://192.168.0.10:8099"
    exit 1
fi

# Stop unless the address starts with http:// or https:// and holds only letters, digits,
# dots, dashes, underscores, colons and slashes. Nothing else belongs in such an address.
if ! expr "$server" : 'https\{0,1\}://[A-Za-z0-9._:/-]\{1,200\}$' >/dev/null; then
    echo "That does not look like a server address. It should look like http://192.168.0.10:8099"
    exit 1
fi

# Find out which user is running this. Root's user number is always 0.
user_number=$(id -u)

# Stop unless this is root: the install script it runs needs root.
if [ "$user_number" != "0" ]; then
    echo "Run this script as root. If you are not logged in as root, put sudo in front:"
    echo "    sudo sh wood-setup.sh $server"
    exit 1
fi

# Stop if curl is not installed. It is the program that downloads the files.
if ! command -v curl >/dev/null 2>&1; then
    echo "curl is not installed. Install it first, then run this again."
    exit 1
fi

# Work out what kind of host this is. Start by assuming it is one this script does not know.
kind=unknown

# Debian, Ubuntu, Mint, Fedora and their relatives say so in the file /etc/os-release.
if grep -q -s -i -E "^(ID|ID_LIKE)=.*(debian|ubuntu|fedora|rhel|centos)" /etc/os-release; then
    kind=linux
fi

# A Proxmox node has the program pct, which manages its containers. This check comes last
# because a Proxmox node is also Debian, and it needs the Proxmox script.
if command -v pct >/dev/null 2>&1; then
    kind=proxmox
fi

# Stop on any other kind of host, before anything is downloaded or changed.
if [ "$kind" = "unknown" ]; then
    echo "This does not look like a Proxmox node, or like Debian, Ubuntu, Mint or Fedora."
    echo "Nothing was changed. The README describes how to set a host up by hand."
    exit 1
fi

# If no user name was typed after the address, and a person is at the keyboard, ask for one.
# "read" waits for a line to be typed. Pressing Enter alone leaves the name empty.
if [ "$user" = "" ]; then
    if [ -t 0 ]; then
        echo "Which user should What's Out of Date log in as on this host?"
        echo "Press Enter for the usual one, wood. For a second copy of What's Out of Date,"
        echo "type its own name, such as wood-dev."
        printf "User name [wood]: "
        read -r user
    fi
fi

# An empty name means the usual one, "wood". The install script checks any other name.
if [ "$user" = "" ]; then
    user=wood
fi

# Make the folder the files go into. Only root can open it.
mkdir -p -m 700 /root/wood-setup

# Go into that folder, so the downloads land there.
cd /root/wood-setup

# Download the gate script. Every kind of host uses the same one.
# In each download: -f stops on an error from the server, -sS hides the progress bar but
# still shows errors, and -o names the file to save.
curl -f -sS -o wood-gate "$server/install/wood-gate"

# Download the settings file for the checks. It only matters for software built from source,
# and the install script leaves alone one that is already on this host.
curl -f -sS -o wood-probe.conf "$server/install/wood-probe.conf"

# Download the uninstall script, for the day you want to undo this.
curl -f -sS -o uninstall.sh "$server/install/uninstall.sh"

# Download the public key of your What's Out of Date server. A public key is safe to copy;
# the private half never leaves that server. The install scripts look for it under this name.
curl -f -sS -o id_ed25519.pub "$server/install/key.pub"

# On a Proxmox node, download the checks script and the install script made for Proxmox.
if [ "$kind" = "proxmox" ]; then
    curl -f -sS -o wood-probe "$server/install/wood-probe"
    curl -f -sS -o install-proxmox-node.sh "$server/install/install-proxmox-node.sh"
fi

# On any other Linux host, download the checks script and the install script made for those.
if [ "$kind" = "linux" ]; then
    curl -f -sS -o wood-host-probe "$server/install/wood-host-probe"
    curl -f -sS -o install-linux-host.sh "$server/install/install-linux-host.sh"
fi

# Say what was found, and where the files are.
echo "This host is: $kind. The files are in /root/wood-setup."
echo ""

# On a Proxmox node, run its install script, passing on the user's name.
if [ "$kind" = "proxmox" ]; then
    sh install-proxmox-node.sh "$user"
fi

# On any other Linux host, run its install script, passing on the user's name.
if [ "$kind" = "linux" ]; then
    sh install-linux-host.sh "$user"
fi
