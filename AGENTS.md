# AGENTS.md

## Project overview

NetGuard is a Windows 10/11 PowerShell firewall scheduler with a self-healing
watchdog and a read-only audit path. Treat changes as security-sensitive and
preserve the documented threat model.

## Compatibility and file handling

- Keep all runtime scripts compatible with both Windows PowerShell 5.1 and
  PowerShell 7.x. Do not use parameters or syntax introduced after 5.1.
- Preserve the UTF-8 BOM on production `.ps1` files so Traditional Chinese text
  remains valid in Windows PowerShell 5.1.
- Never commit logs, `config.json`, Discord webhook URLs, credentials, or other
  machine-specific secrets.

## Design invariants

- External operations must fail visibly: use terminating errors, handle them,
  log actionable context, and return a non-zero exit code on failure.
- Setup and uninstall operations must remain idempotent.
- Rollback may undo only artifacts created or changed by the current operation;
  preserve pre-existing installations and restore overwritten scripts from the
  operation backup.
- The watchdog may repair supported tampering. The audit path must stay
  read-only and must never repair or mutate the machine.
- Do not weaken firewall, scheduled-task, service, account, ACL, or webhook
  protections for implementation convenience.

## Development workflow

- Read the relevant scripts, `README.md`, `CHANGELOG.md`, tests, and CI workflow
  before changing behavior.
- Work on a `codex/<topic>` branch. Do not commit directly to `main`.
- Keep changes focused. Add or update Pester tests for pure functions and
  regression-prone logic.
- Update `README.md` when installation, operation, limitations, or manual
  verification changes. Update `CHANGELOG.md` for user-visible fixes.
- After verification, commit, push, and open a pull request targeting `main`.
- Every pull request must include a concise summary, automated test results,
  security impact, and any administrator-level validation that was not run.

## Verification

- Run PSScriptAnalyzer recursively. Match CI behavior: findings are reported,
  but any finding with severity `Error` fails verification.
- Run the Pester 5 tests in `tests/` with detailed output.
- When available, run compatible tests under both Windows PowerShell 5.1 and
  PowerShell 7.x.
- When invoking Windows PowerShell 5.1 tests on a machine whose default policy
  blocks scripts, use process-local `-ExecutionPolicy Bypass`; do not weaken a
  persistent user or machine execution policy.
- Run `git diff --check` and inspect the final diff before committing.
- Safe static analysis and Pester tests may run automatically.

## Administrator-level system tests

- Full deployment, firewall, scheduled-task, service, account, ACL, watchdog,
  audit, and rollback tests may run without per-command approval only on a
  machine explicitly designated as a NetGuard test machine.
- Before testing, capture the relevant pre-test state and ensure a working
  administrator recovery path exists.
- Always restore networking, services, scheduled tasks, account roles, ACLs,
  and installed NetGuard artifacts to their pre-test state, even after failure.
- Never assume an ordinary workstation is a test machine. If the environment is
  not explicitly designated, limit verification to the safe automated checks.

## Code review rules

Flag changes that introduce any of the following:

- PowerShell 5.1 incompatibility or accidental removal of a production script's
  UTF-8 BOM.
- Rollback or uninstall logic that can delete pre-existing user or system state.
- Audit code that mutates state, or watchdog code that repairs outside the
  documented threat model.
- Secret exposure through source, output, logs, exceptions, or pull-request
  content.
- Firewall, service, task, account, or ACL failures that are swallowed or
  reported as success.
