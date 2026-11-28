# Scripts

- `ci/` — release hygiene and production-profile checks.
- `audit/` — evidence collection, audit manifest generation, and audit-package checks.
- `regression/` — P0/P1/Sprint/phase regression runners retained from the project history.
- `maintenance/` — one-off repair and maintenance helpers; these are not normal production execution paths.

Unless a script accepts an explicit project path, runners resolve or switch to the repository root before invoking project commands.
