# Security Policy

localvault stores secrets, so security reports are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security tab → "Report a vulnerability"** on this repository.

Include what you found, how to reproduce it, and which version and OS you used.
You will get a reply within 7 days.

## Scope

Read the **Threat model** section of the README first. Some behaviour is by design
and out of scope, for example an agent transforming a value (`echo $X | rev`) to
get it past output masking. In scope: anything that lets an agent *read* a hidden
value through localvault itself, bypass owner-only commands, or corrupt or decrypt
the vault without the key.

## Supported versions

Only the latest 0.x release receives fixes.
