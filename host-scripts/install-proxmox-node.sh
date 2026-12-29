#!/bin/sh
# Sets up a Proxmox node so What's Out of Date can read version numbers from it and from
# the containers on it. For any other Linux or Docker host, use install-linux-host.sh instead.
#
# Run it as root, on the Proxmox node. Do this on every node that has something to check.
# Nothing is installed inside the containers.
#
# Before you run it, put these five files together in one folder on that host:
#   install-proxmox-node.sh this script
#   wood-probe              the list of read-only checks What's Out of Date may ask for
#   wood-gate               refuses everything except a request for one of those checks
#   wood-probe.conf         where software built from source is; nothing in it is switched on
#   id_ed25519.pub          the PUBLIC key from What's Out of Date's config/ssh/ folder
#                           (never copy id_ed25519, the file without .pub: that is the private key)
#
# Then run:   sh install-proxmox-node.sh
#
# What it changes on this node:
#   - creates a user called "wood" that has no password
#   - copies the two scripts to /usr/local/sbin/wood-probe and /usr/local/bin/wood-gate
#   - puts the settings file /etc/wood-probe.conf in place, unless this host already has one
#   - adds one sudo rule: the wood user may run wood-probe as root, and nothing else
#   - lets the key log in as wood, where it can only reach wood-gate (no shell, no file copy)
#
# A second copy of What's Out of Date, such as a test copy, should get its own user and its
# own key. Give the user's name after the script's name, and it is used instead of "wood":
#
#             sh install-proxmox-node.sh wood-dev
#
# The name must be "wood" followed by a dash and a word. The first user is left as it is.
#
# Every command is on its own line with a comment above it, so you can read what it does
# before you run it. Running it a second time is safe: it puts the same things in place again.
# uninstall.sh removes everything this script adds.

# Stop at the first command that fails, and treat a misspelled variable name as a failure.
set -eu

# Take the user's name from the word typed after the script's name. Without one, it is "wood".
user=${1:-wood}

# The next three steps check the name. Start by assuming it is not allowed.
name_allowed=no

# Allow the name "wood".
if [ "$user" = "wood" ]; then
    name_allowed=yes
fi

# Allow "wood-" followed by 1 to 27 small letters, digits or dashes, the first not a dash.
if expr "$user" : 'wood-[a-z0-9][a-z0-9-]\{0,26\}$' >/dev/null; then
    name_allowed=yes
fi

# Stop for any other name. This keeps the script away from every user that is not one of
# its own, such as root or your own login.
if [ "$name_allowed" != "yes" ]; then
    echo "The user name must be wood, or start with wood- as in wood-dev. Use small letters, digits and dashes."
    exit 1
fi

# Go to the folder this script is in, so the files next to it are found by name.
cd "$(dirname "$0")"

# Find out which user is running this. Root's user number is always 0.
user_number=$(id -u)

# Stop unless this is root: creating a user and adding a sudo rule both need root.
if [ "$user_number" != "0" ]; then
    echo "Run this script as root. If you are not logged in as root, put sudo in front:"
    echo "    sudo sh install-proxmox-node.sh"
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

# Stop if the settings file is not next to this script.
if [ ! -f wood-probe.conf ]; then
    echo "wood-probe.conf is missing. Put it in the same folder as this script."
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

# Create the user, unless it already exists. It gets a home folder and no password,
# so nobody can log in to it by typing one.
if id "$user" >/dev/null 2>&1; then
    echo "The $user user already exists. Using it."
else
    useradd --create-home --home-dir "/home/$user" --shell /bin/sh "$user"
fi

# Stop if the user's home folder is not where the rest of this script expects it.
if [ ! -d "/home/$user" ]; then
    echo "The $user user exists but has no /home/$user folder. Set this node up by hand (see the README)."
    exit 1
fi

# Copy the checks script into place: owned by root, and only root can change it.
# Every user this script makes shares this one copy, and the gate script below.
install -o root -g root -m 755 wood-probe /usr/local/sbin/wood-probe

# Copy the gate script into place, with the same ownership.
install -o root -g root -m 755 wood-gate /usr/local/bin/wood-gate

# Put the settings file in place, unless this host already has one. It says where software
# built from source is, and every line in it starts switched off. One that is already here
# is left exactly as it is, so what you wrote in it survives an update.
if [ ! -e /etc/wood-probe.conf ]; then
    install -o root -g root -m 644 wood-probe.conf /etc/wood-probe.conf
fi

# Write the sudo rule to a file with a dot in its name. sudo ignores such files, so a
# mistake in it cannot lock anyone out of sudo.
echo "$user ALL=(root) NOPASSWD: /usr/local/sbin/wood-probe" > "/etc/sudoers.d/$user.new"

# Give it the permissions sudo's own rule files have: root may read it, nobody may change it.
chmod 440 "/etc/sudoers.d/$user.new"

# Ask sudo's own checker whether the rule is written correctly. The script stops here if not.
visudo -c -f "/etc/sudoers.d/$user.new"

# The rule is valid, so give the file its real name. From now on sudo uses it.
mv "/etc/sudoers.d/$user.new" "/etc/sudoers.d/$user"

# Make the folder that holds the user's login keys.
mkdir -p "/home/$user/.ssh"

# Give that folder to root, so the user cannot change which keys may log in.
chown root:root "/home/$user/.ssh"

# Let everyone read the folder and only root change it. The SSH server needs to read it.
chmod 755 "/home/$user/.ssh"

# Write this user's login file with one line in it, replacing any earlier one. No other
# user's login file is touched. The line says: this
# key may log in, it always gets wood-gate instead of a shell, and "restrict" switches off
# everything else SSH offers, such as port forwarding.
echo "command=\"/usr/local/bin/wood-gate\",restrict $key" > "/home/$user/.ssh/authorized_keys"

# Give the login file to root as well.
chown root:root "/home/$user/.ssh/authorized_keys"

# Let everyone read the login file and only root change it.
chmod 644 "/home/$user/.ssh/authorized_keys"

# Find this node's own network addresses, to show in the lines below. Start with none.
address=""

# "hostname -I" prints every address this node has, with spaces between them.
if command -v hostname >/dev/null 2>&1; then
    address=$(hostname -I)
fi

# Keep only the first address, by cutting at the first space. It is normally the one other
# machines use to reach this node. If it is not, use the right one in its place.
address=${address%% *}

# If no address was found, use words in its place, so the lines below still make sense.
if [ "$address" = "" ]; then
    address="the-address-of-this-machine"
fi

# Done. Say what to do next.
echo ""
echo "This node is ready."
echo "Add its things to config.yaml as items, with  host: $address"
echo "and, for anything inside a container,  ctid:  set to the container's number."
echo "The README has examples under Proxmox nodes."

# Say which line names the user. It is needed only when that is not the usual "wood".
if [ "$user" = "wood" ]; then
    echo ""
else
    echo ""
    echo "This node was set up for the user $user."
    echo "In config.yaml, under ssh: and hosts:, add this line:"
    echo ""
    echo "    $address: {user: $user}"
fi

# Say what comes after that.
echo ""
echo "Then run a check in What's Out of Date."
