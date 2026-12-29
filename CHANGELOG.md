# Changelog

## Unreleased

- Restore: the uploaded `panel-restore.rsc` (a whole config) is deleted from the router after a dry run or an
  import, and after a full restore once the router has run it. "Upload only" still leaves it there.
- Devices: the list is split into pages (25, 50, 100, 250 or all a page, remembered in the browser), after
  the filter and sort. Ticking the header box selects the page, with a link to select every matching device;
  selections on other pages are kept and counted.
- README: which RouterOS policies each feature needs (backups, commands, sending a config, full restore, binary
  backups, user changes), checked on RouterOS 7.24. A full restore that RouterOS refuses (for example for
  permissions) is reported at once instead of waiting for the router to come back.
- Run commands: "Another account, just for this run" logs in with a username and password typed for that run
  (for example an admin account to change users). The password isn't saved anywhere; the job and audit log show
  the username. Admins only, confirmed like the command account.
- RouterOS binary backups (`.backup`): a Binary backup button on a RouterOS device's page downloads one, made on
  the spot with the command account and deleted from the router afterwards; selecting devices on the Devices
  page makes them as a job, downloaded as one zip. Optional password to encrypt them. Admins only. The files never
  go into git, and a job's files are deleted from the panel a day later.
- Scheduled binary backups (Binary backups page): the same schedule choices as presets, on the RouterOS devices
  with given tags, groups, models or names; the newest few files of each device are kept (encrypted, password
  required), listed on the page and the device's page, with a notification when one fails. Run now button.
  A one-off binary backup can also keep a copy there ("Keep a copy on the panel"), encrypted with the password
  typed or the page's one.
  Kept files can be deleted one at a time or all of a device's; a one-off job's files can be deleted right away
  (Delete now) instead of after a day.
- Full restore: the panel waits for the router to come back after the reset (saving its new SSH key), then
  reports from the router's log whether the restore finished and which lines failed. "Carry on past lines that
  fail" (on by default for a full restore, optional for an import) logs a failing line and runs the rest, instead
  of stopping there; a CHR, for one, recreates its DHCP client after a reset, so that line of a saved config fails.
- Sending a config: when RouterOS stops an import, the job says at which line and why, and for "already exists"
  (importing onto a router that still has those settings) points to the full restore or importing from the next
  line. The Restore window says when an import fits.
- Editing several devices at once no longer opens the tag suggestions by itself.
- README: screenshots of Backup health, the Restore window, a scheduled preset and the phone layout.
- Devices on a phone: a Sort by control (name, group, tags, model, status, last run, time taken), remembered like
  the desktop column sort.
- Notifications: a stale backup message gives the last good backup's date and the last attempt's result; a
  failing config check includes the check's note; a scheduled run's message names the job. With the panel's
  address set (Notifications page), every message links to the device, change or job. The Notifications page can
  send a sample of each kind of message.
- EdgeOS and UFiber OLTs: backups no longer stop after `show version` on devices with a long hostname. The panel
  adds a small model file that gives Oxidized's EdgeOS model a wide terminal (Settings, Device fixes; on by
  default; an existing edgeos.rb of your own is left alone).
- Backup health page: devices with no good backup for a set time (48 hours by default), shown on Devices and sent
  as a notification.
- Config checks: rules that each device's current config must or must not contain (plain text or a regular
  expression), by model, group or tag. Failing devices are listed, marked on their page and notified.
- Scheduled presets: a saved preset can run every 1 to 12 hours, daily at one or more times, on chosen days of the
  week, or monthly (a day, or the last day), on the devices with given tags, groups, models or names, with a
  notification when a run has errors.
- Device page: a Restore window with the commands filled in for that device and version, and for RouterOS, sending
  the saved version back to the router (upload, dry run, import from a line, or full reset and restore that keeps
  users) with the command account. Admins only, confirmed by typing the device's name.
- Restore guides: every command box has the same width and spacing, and a Copy button.
- RouterOS restore guide: check the file first with a dry run; full restore keeps the router's users and passwords
  (`keep-users=yes`), so a router whose default password is on its label can still be logged into; an import that
  stops on a line carries on with `from-line`; the 2-minute limit on `run-after-reset` scripts.
- Update page: release notes are shown formatted (headings, lists, bold, code, links) instead of as raw Markdown.
  Nothing from the notes is passed through as HTML.

## 1.2.0 (2026-12-26)

- **Phones.** The sidebar becomes a bar at the top with a Menu button; the Devices list shows each device on two
  lines; wide tables scroll inside their own box instead of widening the page; fields no longer make the phone zoom in.
- **A device moved to another group keeps its history.** Oxidized saves it in a new file under the new group and
  leaves the old one; the device page now shows versions from both (with the group each was saved under), shows the
  last config from the old group until the first backup in the new one, and "what changed" compares across the move.
  Where two listed devices share a name, each shows only its own group's file.
- Changes page: the change list and the files with no current device each scroll in their own box with the headings
  kept in view; a link at the top jumps to the leftover files, which have their own filter (Tick all ticks only the
  files shown).
- GitHub backup: Cambium (`cambium`, PMP 450) configs get the `.cfg` extension by default. Installs that already
  saved their own extension list keep it; add `cambium = .cfg` there.
- Fixed: opening a device in a group from Extra devices (or from the unknown-model notice) said "Oxidized doesn't
  list this device"; it now opens the device's page.
- Fixed: removing a left-behind file on Changes no longer shows up as an empty version in the device's history.
- Spacing: Save as preset on Run commands, Import CSV on Extra devices, Find chat ID on Notifications, and the Tags
  section of a device's settings window.

## 1.1.1 (2026-12-25)

- The panel image is built on Alpine instead of Debian: 190 MB instead of 416 MB, with far fewer known issues in
  the base system.

## 1.1.0 (2026-12-25)

Fixes:
- After an update, browsers load the new styles and scripts straight away instead of an old cached copy.
- Every page's forms use one layout (fields in a grid, options under their field, buttons below), and the help
  text throughout is rewritten to be shorter and plainer.
- Credentials page tidied: add forms open from an "+ Add" button, each option sits under the field it belongs to, and
  Cancel shows only while editing.
- Copy buttons (deploy key, recovery codes) work on plain http:// addresses too; before, only over HTTPS.
- Device names and groups can no longer point outside Oxidized's folder (e.g. `..` or `a/b`): refused where they're
  typed (Extra devices, bulk edit, group rules, device page, Devices editor), and never passed on to Oxidized
  whatever their source. Groups set on the device page weren't checked before.
- Log out now ends that login on the server too: a copy of the session cookie stops working (it used to keep
  working until it expired). Other logins of the same user aren't affected.
- The panel image has up-to-date pip and setuptools (the base image's older ones have known issues).
- GitHub remote addresses must start the user and host with a letter or digit.
- Run commands: presets keep the account (backup or command), and the page shows which account and user a run
  logs in as; a warning when commands look like changes but the read-only account is selected (#6).
- Changes page: list and remove backup files left behind by renamed or removed devices; removal is a commit, so
  history stays (#7).

New:
- Two-factor sign-in with an authenticator app (codes usable once, lockout after 5 wrong ones) and one-time recovery
  codes. Each user sets it up on the Account page; on the Users page admins can require it for admins or for
  everyone and reset it for a user. A server command turns it off for a user as a last resort.
- Extra devices page: add, edit and remove devices with a form (model, group and tag suggestions, own login,
  Test connection), checks before saving, and CSV import with a preview (#4).
- Source & filters: map LibreNMS OS names to Oxidized models, e.g. `edgeosolt` → `edgeos` (#1).
- Easier device type changes: model suggestions on the device page and in the Devices editor, the default model
  shown, and a warning when Oxidized skips a device for an unknown model (#5).
- Credentials: enable per model and per group (#2).
- Credentials: Edit button on each per-model and per-group entry (backup and command accounts) that fills the form
  with its current values; renaming an entry moves it.
- Older SSH algorithms (host key, key exchange, ciphers, MACs) per device, model or group, without editing the
  raw config (#3).
- Tag suggestions when adding tags (#8).
- Raw config no longer shows secrets: passwords, enable, tokens and header values appear as `<hidden:…>`
  placeholders, which keep their value on save; type over one to change it. Comments and layout are kept.
- More Oxidized settings in the GUI: time limit per backup, default model, DNS lookups, HTTPS certificate checks,
  queue behaviour and run history (Settings, now in sections, with Oxidized's defaults shown); SSH login methods,
  key file, no exec and no keepalive (Settings, and per model or group on Credentials); connection methods per
  model or group. A blank number goes back to Oxidized's default.
- Restore guides for EdgeSwitch and airOS, a note for UFiber OLTs, and general steps for any other model; a
  device's page shows only the guide for its type.
- Update check: admins see "Update available" in the sidebar when a newer release is out, with release notes and
  update steps on a new Updates page. Checks GitHub twice a day; `PANEL_UPDATE_CHECK=0` turns it off.
- Tidier sidebar footer: account with role, theme and log out buttons, version and time zone.
- Messages after an action pop up in the bottom-right corner; errors stay until closed.

## 1.0.0 (2026-12-23)

First release. See the README for the full feature list.
