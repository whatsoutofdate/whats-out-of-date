# Roadmap

What is planned, what might come later, and what those later ideas ask of the code written today.

This file exists so that a feature built now does not have to be rewritten when a later one arrives. When
there are two ways to build something and one of them would block an idea listed here, the other way is
chosen. Nothing in this file is a promise or a date.

## Planned

Roughly in this order.

1. **A view per user.** Each signed-in user can order the dashboard for themselves and hide groups they do
   not look after (both done), and later pick a theme. The default order stays in `config.yaml`. The user's
   choices are in `data/users/<name>.yaml`, as `groups:` and `hidden:`, with room for `theme:`.
2. **Generated passwords.** When a setup guide asks you to create an account for WOOD on another system,
   WOOD offers a password for it, which you can replace with your own.
3. **Themes.**
4. **Forms instead of YAML.** Add and change items from the web page. Reordering the dashboard and the
   Ignore button are the first parts of this.
5. **A rewrite of the documentation**, as the last step before 1.0.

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

### Notifications per user

Today notifications are sent by WOOD to the channels in `config.yaml`, not to people. Sending each user only
what concerns them would build on access control or on the personal filter.

What it asks of code written now: keep "what happened" (the event) separate from "who is told" (the channel
and its filters), as it is today.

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
  `ignores.yaml`. It does not insert text into lines you wrote. It may delete a line of yours when you ask
  it to and it can confirm that nothing else changed.
- **Dashboard order lives in one place**, `settings.groups`, not as a position on every item.
- **A support state never hides a CVE.** Maintenance mode says who still ships fixes. It does not change
  which CVEs are matched or shown.
- **Probe scripts keep a fixed command list.** Nothing a caller sends reaches a shell, and each new probe is
  added to the list by name.
