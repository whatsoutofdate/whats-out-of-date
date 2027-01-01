# Roadmap

What is planned, what might come later, and what those later ideas ask of the code written today.

This file exists so that a feature built now does not have to be rewritten when a later one arrives. When
there are two ways to build something and one of them would block an idea listed here, the other way is
chosen. Nothing in this file is a promise or a date.

## Planned

Roughly in this order. What is finished is in the [changelog](CHANGELOG.md), not here.

1. **What the distribution itself says.** Two things a Linux distribution knows that the vulnerability
   databases do not. The notes on it are under "What the distribution says" below.
   - **Updates waiting on a host.** An operating system item shows whether the release is still
     supported, but not whether the host is patched. A new read-only question for the host probes, "how
     many package updates are waiting, and how many are security updates", would let the dashboard say
     so on the OS row.
   - **CVEs the distribution has already fixed.** A Debian or Ubuntu package of OpenSSL or Python is
     listed with every CVE of its upstream version, although the distribution has fixed most of them
     without changing that version. The first part is built, for Ubuntu: the item's panel shows which
     of them Ubuntu still counts as open ("Affects this computer") and which it does not, and the
     status, the "latest" version, the counts, "needs attention", the alerts and the digest go by
     Ubuntu's list. Still to do:
     - Debian, from its security tracker, read by WOOD itself: a second reader beside Ubuntu's;
     - the same for an operating system row, and for the databases (their programs are not on the path).
2. **Forms instead of YAML.** Add and change items from the web page. Reordering the dashboard, the
   Ignore button and removing a component that is not installed were the first parts of this.
3. **More ready-made presets for common homelab apps.** pfSense and Blue Iris each have a preset that
   knows how to ask the app for its version. The same for other apps people commonly run, so that
   tracking one is a name and an address, not a probe to work out.
4. **A rewrite of the documentation**, as the last step before 1.0.

### What the distribution says

- **Nothing is hidden.** A CVE the distribution does not count as open stays in the list, under its
  own heading and with where that was read. It is never called "fixed": Ubuntu lists what is open, and
  one that is missing was either fixed or never applied to its package.
- **Waiting is not a fault.** Open CVEs with no fix released are counted and listed, but only something
  that can be done (an update, a paid fix) or an exploited CVE asks for attention. The same reasoning
  as maintenance mode.
- **A failed question is not an answer.** If the distribution's list cannot be read, the panel says so
  and shows the version-matched list alone, never "nothing open". Maintenance mode alone never changes the CVE list; only a statement from the
  distribution about that CVE and that package version does.
- **Security updates and CVEs are counted apart.** One update can fix several CVEs, and a CVE can be
  fixed with no update waiting. Neither number is worked out from the other.
- **The probe asks fixed questions.** Counting the updates that are waiting is one more of them: nothing
  from the caller, nothing written to the host, and the host scripts need updating on each host.
- **Only where a distribution publishes it.** For appliances and most apps there is nothing to ask, so
  a match on the version stays what it is: a possible exposure, not a confirmed one.

### Smaller things

- Say that a CVE matched on the version alone is a possible exposure, in the item's panel.
- Tell "nobody has looked" apart from "looked, and the databases have nothing": a setting such as
  `cve: none` on an item or preset, with wording to match, instead of one "CVE coverage unavailable".

- The install scripts expect the public key in a file named `id_ed25519.pub`, a name that assumes a kind
  of key.

## Possible later

Not planned, but likely enough that today's code should leave room for them.

### Access control: a user who may only see some items

An admin decides which items or groups a user can see, and the user cannot change that. This is different
from a user choosing to hide a group in their own view, which is only a filter.

What it asks of code written now:

- **Who is asking must reach the code that builds a reply.** Anything that returns items, counts, events or
  CVEs should be written so that the user can be passed in later, not assume that everyone sees everything.
- **Filtering belongs on the server.** A row hidden only by the web page is still in the API's reply. A
  personal filter may hide rows in the page, but it must never be relied on to keep something private.
- **Keep a user's own choices apart from what an admin sets for them.** The per-user file holds preferences
  that the user owns. A future restriction would be stored with the accounts, where only an admin can
  write it.
- **Items need a stable name to be assigned by.** Today that is the group and the item id, which changes
  when an item is renamed. Anything that stores a reference to an item should cope with one that no longer
  matches, and say so, as `ignores.yaml` and `settings.groups` already do.
- **Counts must be able to follow the view.** The summary numbers are worked out from a list of items, so
  that a shorter list gives matching numbers. The personal filter already works this way: the server leaves
  the hidden groups out of the list and counts what is left.
- **The personal filter is not a starting point for this.** It is lifted by the user with `?all=1`, and a
  hidden item can still be opened. A restriction would be a separate check, made before the filter, that
  the user cannot lift.

### Post-quantum SSH keys

The key WOOD logs in with is a signature key (Ed25519). OpenSSH 10.6 added a hybrid post-quantum key
type, `ssh-mldsa44-ed25519`, which needs both an ML-DSA and an Ed25519 signature to verify. WOOD cannot
use it yet for two reasons: the SSH library it is built on (paramiko, 5.1.0 at the time of writing) does
not support that key type, and a host must run OpenSSH 10.6 or later to accept it.

The key exchange, which is what protects a recorded session from being decrypted later, is already a
post-quantum hybrid (ML-KEM with X25519) whenever the host runs OpenSSH 10.0 or later.

What it asks of code written now:

- Do not build the key's type into file names, settings or page text. Key generation and rotation take
  the type as a value, so a new one is a new option and an ordinary rotation, not a rewrite.
- Rotation must allow two keys of different types at once, because hosts will accept the new type at
  different times. Some may never accept it, so a key can be set per host.
- Record what each connection negotiated (key exchange, key type, the server's version), so the page can
  say which hosts are ready for a newer key.

### Notifications per user

E-mail can now go to people: a user with an address can be sent their own digest and alerts, built from their
own view (their order, less the groups they hid) and drawn in their theme. Still to do:

- **Let a user choose for themselves.** Today an admin sets a person's address and which e-mails they get.
  A "My account" page would let each person do it, and change their own name and password in one place.
- **Each person's own choice of events.** Everyone is sent the kinds listed in `notify.email.immediate`. A
  person should be able to ask for less (only exploited CVEs, say).
- **Other channels per person**, such as a phone notification, once there is a "My account" page to set
  them from.
- **Send one person their digest now.** A button beside a user, for an admin to check what that person is
  told. This matters most once access control decides what a person may see. Today "Send the digest now"
  mails only the shared address and whoever pressed it.
- **Send everyone's at once, for testing only.** Useful while developing, annoying in real use, so it
  belongs behind a development setting and not on the page. Until then the request `POST /api/test/digest`
  does it.

What it asks of code written now: keep "what happened" (the event) separate from "who is told" (the channel
and its filters), as it is today.

### More ways to sign in

A second step at sign-in (a code from an authenticator app, TOTP), and sign-in without a password (passkeys).

What it asks of code written now: the accounts file keeps each person as a record with named details
(`first`, `last`, `email`, `mail`), read with defaults, so a new detail is a new key and an old file still
loads. A sign-in method would be stored the same way: its secret beside the password hash, never returned by
the API, with only "is it set up" shown. Sign-in itself is one function (`Auth.login`), which is where a
second step would be asked for.

### Teams or owners on items

A label on an item or group saying who looks after it, which the personal filter, access control and
notifications could all use.

What it asks of code written now: do not give an existing field a second meaning to stand in for this. A
group is where an item is shown, not who owns it.

## Decided

Choices already made, with the reason, so they are not reopened by accident.

- **The configuration files are the source of truth.** Anything WOOD writes for you goes into a file you can
  read, with a backup of the version it replaced. There is no hidden setting in the database.
- **WOOD only rewrites text it owns.** It rewrites the `settings.groups` block and the whole of
  `ignores.yaml`. It does not insert text into lines you wrote. It may delete a line of yours, or one entry
  of a list, when you ask it to and it can confirm that nothing else changed.
- **Dashboard order lives in one place**, `settings.groups`, not as a position on every item.
- **A support state never hides a CVE.** Maintenance mode says who still ships fixes. It does not change
  which CVEs are matched or shown.
- **Probe scripts keep a fixed command list.** Nothing a caller sends reaches a shell, and each new probe is
  added to the list by name.
- **Only colours reach the page from a theme.** A value that is not a plain colour is refused, so a theme file
  shared by someone else cannot carry anything but colours.
- **A theme is colours and a style is sizes and font**, in separate files chosen separately, so any theme
  goes with any style. Only numbers within limits and font names from a fixed list reach the page from a style.
- **A failed check is never read for a version.** How the command ended is looked at first. "Not installed"
  is its own answer, with no version, and is the only state in which a component can be removed with a button.
- **What a host runs is decided on the host.** Software built from source is listed in a root-only file on
  the host itself. WOOD sends a name, never a path or a user, and WOOD cannot write that file.
