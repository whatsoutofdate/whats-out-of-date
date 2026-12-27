#!/bin/sh
# Removes everything install-linux-host.sh or install-proxmox-node.sh added to this host.
# Run it as root:   sh uninstall.sh
#
# It removes:
#   - the sudo rule for the wood user
#   - /usr/local/sbin/wood-probe and /usr/local/bin/wood-gate
#   - the wood user and its home folder, /home/wood
#
# Do not run it if this host had its own user called "wood" before What's Out of Date:
# the last step deletes that user and everything in its home folder.

# Stop at the first command that fails, and treat a misspelled variable name as a failure.
set -eu

# Find out which user is running this. Root's user number is always 0.
user_number=$(id -u)

# Stop unless this is root: removing a user and a sudo rule both need root.
if [ "$user_number" != "0" ]; then
    echo "Run this script as root."
    exit 1
fi

# Remove the sudo rule. From here on the wood user can run nothing as root.
rm -f /etc/sudoers.d/wood

# Remove a half-written rule file, in case an install stopped part way.
rm -f /etc/sudoers.d/wood.new

# Remove the checks script.
rm -f /usr/local/sbin/wood-probe

# Remove the gate script.
rm -f /usr/local/bin/wood-gate

# Remove the wood user and its home folder, which holds the key's login file.
# userdel may print that it found no mail spool. That is harmless: the wood user never had mail.
if id wood >/dev/null 2>&1; then
    userdel --remove wood
else
    echo "There is no wood user to remove."
fi

# Done.
echo ""
echo "What's Out of Date can no longer log in to this host."
echo "Remove this host's items from config.yaml, or they will show as unreachable."
