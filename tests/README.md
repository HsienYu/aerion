# Aerion tests
This folder contains regression tests that are organized separately from source code and mirror key source package paths.
## How to run
Run all tests:
`go test ./...`
Run only security hardening regressions added for Phase 0:
`go test ./tests/internal/...`
## Structure
`tests/internal/email`:
- Attachment filename/path hardening tests (`internal/email/download.go` behavior)
`tests/internal/smtp`:
- SMTP STARTTLS fail-closed behavior tests (`internal/smtp/client.go` behavior)
`tests/internal/crypto`:
- Fallback key-file storage format and migration tests (`internal/crypto/crypto.go` behavior)
## Fixtures and shared helpers
Current tests are self-contained and use `testing.T.TempDir()`.
If shared fixtures/helpers are needed later, add:
- `tests/fixtures/`
- `tests/helpers/`
## Coverage expectations
These tests are focused on security regressions introduced by Phase 0 hardening work.
They do not replace broader unit/integration coverage across mail, sync, and frontend flows.
