"""The install scripts are meant to be read by someone who does not write shell: one plain command
per line, a comment above every step, and the same paths the probe scripts and the README use."""
import ast
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "host-scripts"
INSTALLERS = ["install-linux-host.sh", "install-proxmox-node.sh", "uninstall.sh", "wood-setup.sh"]
KEY_PATTERN = "(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+) [A-Za-z0-9+/=]+( [A-Za-z0-9@._-]+)?"


USER_CHECK = """name_allowed=no

# Allow the name "wood".
if [ "$user" = "wood" ]; then
    name_allowed=yes
fi

# Allow "wood-" followed by 1 to 27 small letters, digits or dashes, the first not a dash.
if expr "$user" : 'wood-[a-z0-9][a-z0-9-]\\{0,26\\}$' >/dev/null; then
    name_allowed=yes
fi
"""


def commands(name):
    """(line number, text) of every line that is not blank and not a comment."""
    lines = (SCRIPTS / name).read_text(encoding="utf-8").split("\n")
    return [(n, line) for n, line in enumerate(lines, 1) if line.strip() and not line.lstrip().startswith("#")]


@pytest.mark.parametrize("name", INSTALLERS)
def test_no_line_joins_two_commands(name):
    for n, line in commands(name):
        bare = re.sub(r'"(\\.|[^"\\])*"', '""', line)          # what is inside quotes is text, not shell
        bare = re.sub(r";\s*then\s*$", "", bare)                # "if ...; then" is one statement
        for joiner in ("&&", "||", ";", "|", "`"):
            assert joiner not in bare, f"{name}:{n} joins commands with {joiner!r}: {line}"


@pytest.mark.parametrize("name", INSTALLERS)
def test_every_step_has_a_comment_above_it(name):
    lines = (SCRIPTS / name).read_text(encoding="utf-8").split("\n")
    assert lines[0] == "#!/bin/sh" and "\r" not in "".join(lines)
    for n, line in enumerate(lines[1:], 2):
        if not line.strip() or line.startswith(("#", " ")) or line in ("else", "fi") or line.startswith("echo "):
            continue                                            # inside a block, or a message that explains itself
        above = lines[n - 2]
        assert above.startswith("#"), f"{name}:{n} has no comment above it: {line}"


def test_the_two_installers_differ_only_in_what_they_install():
    linux = [line for _, line in commands("install-linux-host.sh") if not line.lstrip().startswith("echo ")]
    proxmox = [line for _, line in commands("install-proxmox-node.sh") if not line.lstrip().startswith("echo ")]
    assert [line.replace("wood-host-probe", "wood-probe") for line in linux] == proxmox


def test_the_installers_use_the_paths_the_gate_and_the_readme_use():
    gate = (SCRIPTS / "wood-gate").read_text(encoding="utf-8")
    assert "exec sudo -n /usr/local/sbin/wood-probe" in gate
    for name in INSTALLERS[:2]:
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        assert "/usr/local/sbin/wood-probe\n" in text and "wood-gate /usr/local/bin/wood-gate\n" in text
        assert 'echo "$user ALL=(root) NOPASSWD: /usr/local/sbin/wood-probe" > "/etc/sudoers.d/$user.new"' in text
        assert 'echo "command=\\"/usr/local/bin/wood-gate\\",restrict $key" > "/home/$user/.ssh/authorized_keys"' in text
        assert "user=${1:-wood}\n" in text and USER_CHECK in text
        assert f'grep -q -x -E "{KEY_PATTERN}" id_ed25519.pub' in text
        # the settings file is put in place once and never replaced
        assert ("if [ ! -e /etc/wood-probe.conf ]; then\n"
                "    install -o root -g root -m 644 wood-probe.conf /etc/wood-probe.conf\nfi\n") in text
        assert text.count("/etc/wood-probe.conf") == 3                # the two lines above and the header
    removed = (SCRIPTS / "uninstall.sh").read_text(encoding="utf-8")
    for path in ('"/etc/sudoers.d/$user"', "/usr/local/sbin/wood-probe", "/usr/local/bin/wood-gate", "/etc/wood-probe.conf"):
        assert f"rm -f {path}\n" in removed
    assert "user=${1:-wood}\n" in removed and USER_CHECK in removed
    assert 'userdel --remove "$user"\n' in removed


@pytest.mark.parametrize("key, accepted", [
    ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc+/= wood", True),
    ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc", True),
    ("ssh-rsa AAAAB3NzaC1yc2E user@host.lan", True),
    ("ecdsa-sha2-nistp256 AAAAE2VjZHNh x", True),
    ('ssh-ed25519 AAAA" ,no-pty wood', False),
    ('command="sh" ssh-ed25519 AAAA wood', False),
    ("ssh-ed25519 AAAA wood extra words", False),
    ("-----BEGIN OPENSSH PRIVATE KEY-----", False),
    ("ssh-ed25519", False),
    ("", False),
])
def test_what_counts_as_a_public_key(key, accepted):
    assert bool(re.fullmatch(KEY_PATTERN, key)) is accepted


@pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX shell")
@pytest.mark.parametrize("name", INSTALLERS)
def test_the_scripts_parse(name):
    assert subprocess.run([shutil.which("sh"), "-n", str(SCRIPTS / name)], capture_output=True, timeout=30).returncode == 0


@pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX shell")
@pytest.mark.parametrize("name, accepted", [
    ("wood", True), ("wood-dev", True), ("wood-test-2", True), ("wood-" + "a" * 27, True),
    ("root", False), ("sean", False), ("woody", False), ("wood-", False), ("wood--x", False), ("wood-Dev", False),
    ("wood dev", False), ("wood-dev;id", False), ("wood-$(id)", False), ("../wood", False), ("wood-" + "a" * 28, False),
    ("-wood", False), ("wood\nroot", False), ("wood-a\nroot", False), ("", False),
])
def test_which_user_names_the_scripts_accept(name, accepted):
    """Runs only the scripts' own name check, with the name passed as a value and never as shell text."""
    # through the environment: on Windows an argument with a line break in it does not arrive whole
    done = subprocess.run([shutil.which("sh"), "-c", 'user=$WOOD_TEST_NAME\n' + USER_CHECK + 'echo "$name_allowed"'],
                          env={**os.environ, "WOOD_TEST_NAME": name}, capture_output=True, text=True, timeout=30)
    assert done.stdout.strip() == ("yes" if accepted else "no")


def test_the_setup_script_fetches_only_files_the_server_hands_out():
    # read from the source: importing the app here would start it on the real /data folder
    source = (SCRIPTS.parent / "app" / "main.py").read_text(encoding="utf-8")
    served = ast.literal_eval(re.search(r"^INSTALL_FILES = (\(.*?\))$", source, re.M | re.S).group(1))
    text = (SCRIPTS / "wood-setup.sh").read_text(encoding="utf-8")
    fetched = re.findall(r'curl -f -sS -o (\S+) "\$server/install/(\S+)"', text)
    downloads = [line for _, line in commands("wood-setup.sh") if line.lstrip().startswith("curl ")]
    assert len(fetched) == len(downloads) == 8                      # every download has this one form
    for saved, name in fetched:
        assert name in served + ("key.pub",)
        assert saved == ("id_ed25519.pub" if name == "key.pub" else name)
    assert len(served) == 8
    for name in served:
        assert (SCRIPTS / name).is_file()
    assert 'sh install-proxmox-node.sh "$user"\n' in text and 'sh install-linux-host.sh "$user"\n' in text


@pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX shell")
@pytest.mark.parametrize("address, accepted", [
    ("http://192.168.0.10:8099", True), ("https://wood.example.org", True), ("http://host/wood", True),
    ("ftp://host", False), ("http://", False), ("http://host;id", False), ("http://host $(id)", False),
    ("http://host`id`", False), ("http://host?x=1", False), ("host:8099", False), ("http://host\nx", False),
])
def test_which_server_addresses_the_setup_script_accepts(address, accepted):
    text = (SCRIPTS / "wood-setup.sh").read_text(encoding="utf-8")
    line = re.search(r"^if ! (expr \"\$server\" : .*) >/dev/null; then$", text, re.M).group(1)
    done = subprocess.run([shutil.which("sh"), "-c", 'server=$WOOD_TEST_ADDRESS\n' + line],
                          env={**os.environ, "WOOD_TEST_ADDRESS": address}, capture_output=True, text=True, timeout=30)
    assert (done.returncode == 0) is accepted
