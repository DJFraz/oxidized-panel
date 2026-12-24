# Security

The panel holds device passwords and can run commands on network equipment, so security reports are welcome and
taken seriously.

## Reporting a vulnerability

Please **don't open a public issue**. Use GitHub's private reporting instead: on this repository's **Security** tab,
click **Report a vulnerability**. Only the maintainer sees the report.

Include what you can: the panel version (shown at the bottom of the left menu), how to reproduce it, and what an
attacker could do with it. You'll get an answer within a few days. Once a fix is released, the report is published
with credit to you, unless you'd rather stay anonymous.

## Supported versions

Only the newest release gets security fixes. Updating is described in the README under "Updating".

## Scope

In scope: the panel's own code in this repository (login, roles, sessions, the Oxidized web proxy, stored secrets,
the command runner, the GitHub push).

Out of scope: Oxidized itself, LibreNMS, Caddy and Docker (report those to their projects), and setups that go
against the README's security notes, such as exposing the panel over plain HTTP to the internet.
