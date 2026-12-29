#!/bin/sh
# Removes everything install-linux-host.sh or install-proxmox-node.sh added to this host.
# Run it as root:   sh uninstall.sh
#
# It removes:
#   - the sudo rule for the wood user
#   - the wood user and its home folder, /home/wood
#   - /usr/local/sbin/wood-probe, /usr/local/bin/wood-gate and the settings file
#     /etc/wood-probe.conf, unless another user that an install script made still needs them
#
# If the install was run with another user name, give the same name here:
#
#             sh uninstall.sh wood-dev
#
# Do not run it if this host had its own user of that name before What's Out of Date:
# it deletes that user and everything in its home folder.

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

# Find out which user is running this. Root's user number is always 0.
user_number=$(id -u)

# Stop unless this is root: removing a user and a sudo rule both need root.
if [ "$user_number" != "0" ]; then
    echo "Run this script as root. If you are not logged in as root, put sudo in front:"
    echo "    sudo sh uninstall.sh"
    exit 1
fi

# Remove the sudo rule. From here on the user can run nothing as root.
rm -f "/etc/sudoers.d/$user"

# Remove a half-written rule file, in case an install stopped part way.
rm -f "/etc/sudoers.d/$user.new"

# Remove the user and its home folder, which holds the key's login file.
# userdel may print that it found no mail spool. That is harmless: the user never had mail.
if id "$user" >/dev/null 2>&1; then
    userdel --remove "$user"
else
    echo "There is no $user user to remove."
fi

# Look for a sudo rule that still names the checks script. One is left when an install
# script was also run for another user. Remove the two scripts and the settings file only when
# there is none.
if grep -q -s "/usr/local/sbin/wood-probe" /etc/sudoers.d/*; then
    echo "Another user still uses the checks script, the gate script and the settings file, so they stay."
else
    rm -f /usr/local/sbin/wood-probe
    rm -f /usr/local/bin/wood-gate
    rm -f /etc/wood-probe.conf
fi

# Done.
echo ""
echo "What's Out of Date can no longer log in to this host as $user."
echo "Remove this host's items from config.yaml, or they will show as unreachable."
