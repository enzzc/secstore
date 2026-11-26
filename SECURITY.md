# Security policy

## Reporting a vulnerability

Please don't open a public issue for security problems. Report them
privately through GitHub instead: on this repository, go to
**Security → Report a vulnerability**.

Include what you found, how to reproduce it, and what an attacker gains.
You should get a first reply within a week.

## Supported versions

Only the latest release gets security fixes.

## Scope

secstore protects secret values against someone who can read the database
or its backups but doesn't have the key encryption keys. It does not hide
metadata (org IDs, key names, versions, timestamps, value lengths) and does
not protect against rollback by someone who can write to the database. See
the "Threat model" section of the package documentation for details.
Reports about those documented limitations are welcome as suggestions, but
are not treated as vulnerabilities.
