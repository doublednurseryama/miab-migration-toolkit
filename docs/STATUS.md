# Current status — 2026-12-10

Development authorized; production migration not authorized. Initial aggregate source inventory implemented in inventory.py. Python 3.12.16, seven synthetic unittest cases passed locally. No actual MIAB or mailcow instance tested. No release or deployment. AI-generated implementation under human direction; model/effort not independently available in this environment.

Next authorized task: extend synthetic fixtures for actual MIAB schema variations, aliases (including domain/auto aliases), quota semantics and archived accounts; implement a separate aggregate target inventory using sanitized mailcow API fixtures. Establish compatibility report with explicit unknowns and mismatch warnings; never infer import readiness from a recognized hash prefix. Then design a dry-run provisioning plan with synthetic conflict checks. Do not implement write operations before review of actual target API/schema and isolated test design.

Known gaps: no source-version discovery, disk usage, domain mapping, alias destinations, target discovery, password import, mailbox sync, Nextcloud or SSO. Current output only classifies known hash prefixes (not valid hash contents or target compatibility). Unknown schemes are grouped and never printed. CI configuration pending verification. No production testing.

Reproduce: python3 -m unittest discover -s tests -v
Run inventory on an authorized administrator-prepared database snapshot: python3 inventory.py --db /path/to/users.sqlite
