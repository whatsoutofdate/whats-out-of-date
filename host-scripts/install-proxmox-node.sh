#!/bin/sh
# Sets up a Proxmox node so What's Out of Date can read version numbers from it and from
# the containers on it. For any other Linux or Docker host, use install-linux-host.sh instead.
#
# Run it as root, on the Proxmox node. Do this on every node that has something to check.
# Nothing is installed inside the containers.
#
# Before you run it, put these four files together in one folder on that host:
#   install-proxmox-node.sh this script
#   wood-probe              the list of read-only checks What's Out of Date may ask for
#   wood-gate               refuses everything except a request for one of those checks
#   id_ed25519.pub          the PUBLIC key from What's Out of Date's config/ssh/ folder
#                           (never copy id_ed25519, the file without .pub: that is the private key)
#
# Then run:   sh install-proxmox-node.sh
#
# What it changes on this node:
#   - creates a user called "wood" that has no password
#   - copies the two scripts to /usr/local/sbin/wood-probe and /usr/local/bin/wood-gate
#   - adds one sudo rule: the wood user may run wood-probe as root, and nothing else
#   - lets the key log in as wood, where it can only reach wood-gate (no shell, no file copy)
#
# Every command is on its own line with a comment above it, so you can read what it does
# before you run it. Running it a second time is safe: it puts the same things in place again.
# uninstall.sh removes everything this script adds.

# Stop at the first command that fails, and treat a misspelled variable name as a failure.
set -eu

# Go to the folder this script is in, so the files next to it are found by name.
cd "$(dirname "$0")"

# Find out which user is running this. Root's user number is always 0.
user_number=$(id -u)

# Stop unless this is root: creating a user and adding a sudo rule both need root.
if [ "$user_number" != "0" ]; then
    echo "Run this script as root."
    exit 1
fi

# Stop if the checks script is not next to this script.
if [ ! -f wood-probe ]; then
    echo "wood-probe is missing. Put it in the same folder as this script."
    exit 1
fi

# Stop if the gate script is not next to this script.
if [ ! -f wood-gate ]; then
    echo "wood-gate is missing. Put it in the same folder as this script."
    exit 1
fi

# Stop if the public key is not next to this script.
if [ ! -f id_ed25519.pub ]; then
    echo "id_ed25519.pub is missing. Copy it from What's Out of Date's config/ssh/ folder."
    exit 1
fi

# Stop if sudo is not installed. Proxmox does not come with it, and this script does not
# install software for you.
if ! command -v sudo >/dev/null 2>&1; then
    echo "sudo is not installed. Install it first:  apt install sudo"
    exit 1
fi

# Count the lines in the key file. A public key is exactly one line.
key_lines=$(grep -c "" id_ed25519.pub)

# Stop if the key file has more or fewer lines than one.
if [ "$key_lines" != "1" ]; then
    echo "id_ed25519.pub must hold exactly one line. Is it the right file?"
    exit 1
fi

# Stop unless that line looks like a public key: a key type, the key itself, and an optional
# plain name. This also refuses a private key, and anything with quotes or other odd characters.
if ! grep -q -x -E "(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+) [A-Za-z0-9+/=]+( [A-Za-z0-9@._-]+)?" id_ed25519.pub; then
    echo "id_ed25519.pub does not look like a public key. Is it the right file?"
    exit 1
fi

# Read the key into a variable, to write it into the login file further down.
key=$(cat id_ed25519.pub)

# Create the wood user, unless it already exists. It gets a home folder and no password,
# so nobody can log in to it by typing one.
if id wood >/dev/null 2>&1; then
    echo "The wood user already exists. Using it."
else
    useradd --create-home --home-dir /home/wood --shell /bin/sh wood
fi

# Stop if the wood user's home folder is not where the rest of this script expects it.
if [ ! -d /home/wood ]; then
    echo "The wood user exists but has no /home/wood folder. Set this node up by hand (see the README)."
    exit 1
fi

# Copy the checks script into place: owned by root, and only root can change it.
install -o root -g root -m 755 wood-probe /usr/local/sbin/wood-probe

# Copy the gate script into place, with the same ownership.
install -o root -g root -m 755 wood-gate /usr/local/bin/wood-gate

# Write the sudo rule to a file with a dot in its name. sudo ignores such files, so a
# mistake in it cannot lock anyone out of sudo.
echo "wood ALL=(root) NOPASSWD: /usr/local/sbin/wood-probe" > /etc/sudoers.d/wood.new

# Give it the permissions sudo's own rule files have: root may read it, nobody may change it.
chmod 440 /etc/sudoers.d/wood.new

# Ask sudo's own checker whether the rule is written correctly. The script stops here if not.
visudo -c -f /etc/sudoers.d/wood.new

# The rule is valid, so give the file its real name. From now on sudo uses it.
mv /etc/sudoers.d/wood.new /etc/sudoers.d/wood

# Make the folder that holds the wood user's login keys.
mkdir -p /home/wood/.ssh

# Give that folder to root, so the wood user cannot change which keys may log in.
chown root:root /home/wood/.ssh

# Let everyone read the folder and only root change it. The SSH server needs to read it.
chmod 755 /home/wood/.ssh

# Write the login file with one line in it, replacing any earlier one. The line says: this
# key may log in, it always gets wood-gate instead of a shell, and "restrict" switches off
# everything else SSH offers, such as port forwarding.
echo "command=\"/usr/local/bin/wood-gate\",restrict $key" > /home/wood/.ssh/authorized_keys

# Give the login file to root as well.
chown root:root /home/wood/.ssh/authorized_keys

# Let everyone read the login file and only root change it.
chmod 644 /home/wood/.ssh/authorized_keys

# Done. Say what to do next.
echo ""
echo "This node is ready."
echo "Add its things to config.yaml as items, with host: set to this node's address and,"
echo "for anything inside a container, ctid: set to the container's number."
echo "The README has examples under Proxmox nodes."
