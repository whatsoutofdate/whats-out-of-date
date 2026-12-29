"""Software built from source is listed in a settings file on the host. The caller sends a name; what
runs, and as whom, comes from that file. Most of this needs root on Linux to try for real, so those
tests are skipped elsewhere and the rest check the scripts' text and what they refuse."""
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "host-scripts"
PROBES = ["wood-probe", "wood-host-probe"]
SH = shutil.which("sh")
IS_ROOT = hasattr(os, "getuid") and os.getuid() == 0 and bool(shutil.which("runuser"))
needs_sh = pytest.mark.skipif(not SH, reason="needs a POSIX shell")
needs_root = pytest.mark.skipif(not IS_ROOT, reason="needs root on Linux, with runuser")


def text(name):
    return (SCRIPTS / name).read_text(encoding="utf-8")


def settings_code(name):
    """The part of a probe script that reads the settings file."""
    return re.search(r"^# Software built from source is not in a standard place.*?^}\n(?=\nprobe=)", text(name), re.M | re.S).group(0)


def test_both_probe_scripts_read_the_settings_file_the_same_way():
    assert settings_code("wood-probe") == settings_code("wood-host-probe")
    for name in PROBES:
        build = re.search(r"^    build-version\).*?;;\n", text(name), re.M | re.S).group(0)
        check = re.search(r"^    check-settings\).*?exit 0 ;;\n", text(name), re.M | re.S).group(0)
        assert build in text("wood-probe") and check in text("wood-probe")


@pytest.mark.parametrize("name", PROBES)
def test_what_runs_comes_from_the_file_and_is_only_ever_asked_its_version(name):
    body = text(name)
    assert "SETTINGS=/etc/wood-probe.conf\n" in body and body.count("SETTINGS=") == 1
    runs = re.findall(r"^.*\$run_path.*$", body, re.M)
    assert [line.strip() for line in runs if "exec" in line] and all(
        line.strip() in ('run_user=$u; run_path=$p', 'exec runuser -u "$run_user" -- "$run_path" --version 2>&1 ;;')
        for line in runs)
    assert "the user must not be root" in body and 'starting with /' in body
    assert "IK_LLAMA" not in body                                   # no settings inside the script any more
    assert not re.search(r"^\s*(\.|source|eval)\s", body, re.M)       # the file is read, never run as shell


def test_the_file_the_installers_put_in_place_switches_nothing_on():
    lines = text("wood-probe.conf").split("\n")
    assert "\r" not in text("wood-probe.conf")
    assert all(line.startswith("#") or line == "" for line in lines)
    assert "#MyApp   User1   /home/User1/myapp/myapp" in lines
    assert "sudo wood-probe check-settings" in text("wood-probe.conf")


@needs_sh
@pytest.mark.parametrize("script", PROBES)
@pytest.mark.parametrize("args, message", [
    (["build-version"], "wrong number of arguments"),
    (["build-version", "MyApp", "extra"], "wrong number of arguments"),
    (["build-version", "my app"], "bad name"),
    (["build-version", "MyApp;id"], "bad name"),
    (["build-version", "$(id)"], "bad name"),
    (["build-version", "../MyApp"], "bad name"),
    (["build-version", "/usr/bin/id"], "bad name"),
    (["build-version", "-MyApp"], "bad name"),
    (["build-version", "a" * 65], "name too long"),
    (["check-settings", "extra"], "wrong number of arguments"),
])
def test_the_probe_scripts_refuse_a_name_that_is_not_a_plain_word(script, args, message):
    done = subprocess.run([SH, str(SCRIPTS / script), *args], capture_output=True, text=True, timeout=30)
    assert done.returncode == 2 and done.stdout == "" and done.stderr.strip() == f"wood-probe: {message}"


def test_the_gate_lets_the_new_questions_through_as_they_are():
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.- ")
    for command in ("wood-probe build-version MyApp", "wood-probe build-version ik-llama", "wood-probe check-settings"):
        assert not set(command) - allowed and 2 <= len(command.split()) <= 5


# ---- from here on: tried for real, as root

@pytest.fixture
def host():
    """A copy of the host probe that reads its settings from a temporary file, and a program to list."""
    top = Path(tempfile.mkdtemp(prefix="woodprobe"))
    os.chmod(top, 0o755)
    program = top / "myapp"
    program.write_text('#!/bin/sh\n[ "$#" = 1 ] && [ "$1" = "--version" ] || exit 9\necho "myapp 1.2.3, run by $(id -un)"\n')
    os.chmod(program, 0o755)
    settings = top / "wood-probe.conf"
    script = top / "wood-probe"
    script.write_text(text("wood-host-probe").replace("SETTINGS=/etc/wood-probe.conf", f"SETTINGS={settings}"))

    def run(*args, lines=None, mode=0o644):
        if lines is not None:
            settings.write_text(lines)
            os.chmod(settings, mode)
        return subprocess.run([SH, str(script), *args], capture_output=True, text=True, timeout=30)
    run.top, run.program, run.settings = top, program, settings
    yield run
    shutil.rmtree(top, ignore_errors=True)


@needs_root
def test_a_listed_program_is_run_as_its_user_with_version_only(host):
    done = host("build-version", "MyApp", lines=f"# a comment\n\nOther nobody /bin/false\nMyApp   nobody   {host.program}\n")
    assert done.returncode == 0 and done.stdout.strip() == "myapp 1.2.3, run by nobody"
    assert host("build-version", "MyApp", lines=f"MyApp nobody {host.program}\r\n").stdout.strip() == "myapp 1.2.3, run by nobody"
    assert host("build-version", "MyApp", lines=f"MyApp nobody {host.program}").returncode == 0      # no line break at the end
    old = host("ik-llama-build", lines=f"ik-llama nobody {host.program}\n")                         # the earlier name
    assert old.returncode == 0 and "run by nobody" in old.stdout


@needs_root
@pytest.mark.parametrize("line, message", [
    ("MyApp root {program}", "the user must not be root"),
    ("MyApp nosuchuser {program}", "there is no user nosuchuser on this host"),
    ("MyApp nobody myapp", "the path must be a full one, starting with /"),
    ("MyApp nobody {program} --help", "a line holds three words, so a path with a space in it cannot be used"),
    ("MyApp nobody", "a line needs a name, a user and a path"),
    ("MyApp nobody {program}.missing", "nobody cannot see a program at {program}.missing"),
    ("MyApp no;body {program}", "the user name has a character that is not allowed"),
])
def test_a_line_that_cannot_be_used_is_refused_with_the_reason(host, line, message):
    done = host("build-version", "MyApp", lines=line.format(program=host.program) + "\n")
    assert done.returncode == 2 and done.stdout == ""
    assert done.stderr.strip() == "wood-probe: MyApp in the settings file: " + message.format(program=host.program)


@needs_root
def test_only_names_in_the_file_run_and_the_file_must_be_roots_alone(host):
    listed = f"MyApp nobody {host.program}\n"
    assert host("build-version", "Other", lines=listed).stderr.strip() == "wood-probe: Other is not in the settings file"
    assert host("build-version", "myapp", lines=listed).returncode == 2                              # the name is matched exactly
    assert host("build-version", "MyApp", lines="#" + listed).returncode == 2                        # switched off
    for mode in (0o664, 0o646, 0o666):
        assert host("build-version", "MyApp", lines=listed, mode=mode).stderr.strip() == \
            "wood-probe: only root may be able to change the settings file"
    host("build-version", "MyApp", lines=listed)
    os.chown(host.settings, 65534, 0)
    assert host("build-version", "MyApp").stderr.strip() == "wood-probe: the settings file must belong to root"
    host.settings.unlink()
    assert "there is no settings file" in host("build-version", "MyApp").stderr
    real = host.top / "real.conf"
    real.write_text(listed)
    host.settings.symlink_to(real)
    assert host("build-version", "MyApp").stderr.strip() == "wood-probe: the settings file must not be a link"


@needs_root
def test_a_program_the_user_may_not_run_is_refused(host):
    os.chmod(host.program, 0o700)
    done = host("build-version", "MyApp", lines=f"MyApp nobody {host.program}\n")
    assert done.returncode == 2 and "nobody is not allowed to run" in done.stderr


@needs_root
def test_check_settings_goes_through_the_file_line_by_line(host):
    done = host("check-settings", lines="# nothing switched on\n\n")
    assert done.returncode == 0 and "is in order and lists nothing yet" in done.stdout
    done = host("check-settings", lines=f"# header\nMyApp nobody {host.program}\nBad root {host.program}\nMyApp nobody {host.program}\n")
    out = done.stdout.strip().split("\n")
    assert done.returncode == 1
    assert out[0] == f"line 2, MyApp: ok, runs {host.program} as nobody"
    assert out[1] == "line 3, Bad: PROBLEM: the user must not be root"
    assert out[2] == "line 4, MyApp: PROBLEM: this name is already listed above, and the first line is the one used"
    assert host("check-settings", lines=f"MyApp nobody {host.program}\n").returncode == 0


@needs_sh
@pytest.mark.skipif(not hasattr(os, "getuid") or os.getuid() == 0 or os.name == "nt", reason="needs an ordinary user on Linux")
def test_a_settings_file_that_is_not_roots_is_never_used(host):
    done = host("build-version", "MyApp", lines=f"MyApp nobody {host.program}\n")
    assert done.returncode == 2 and done.stderr.strip() == "wood-probe: the settings file must belong to root"
