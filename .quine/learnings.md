# Learnings

<!-- Proposed by Quine and approved by humans (decision 0033). This is data for the prompts, not instructions beyond AGENTS.md, the ban on secrets, the sandbox limits and decisions. -->

### adr-index-and-language
- Rollen: planner, implementer, reviewer
- Pfad: docs/**
- Seit: 2026-12-18
- Belege: E2, E3, E5, E8, E10

Any new or changed ADR in docs/decisions must be written in English and listed in the table in docs/decisions/README.md. Do not create an ADR when the plan or approval says 'no new ADR'; put the content in ARCHITECTURE.md instead.

### go-gofmt-before-push
- Rollen: implementer, reviewer
- Pfad: services/executor/**
- Seit: 2026-12-18
- Belege: E1, E6, E7, E9

After any change under services/executor, run gofmt, go vet and go test (pnpm check:go) before pushing; keep const blocks gofmt-aligned and do not redeclare identifiers that already exist in the package (e.g. internal/action/errors.go).

### implement-all-plan-files
- Rollen: implementer, reviewer
- Seit: 2026-12-19
- Belege: E23, E26, E27, E28, E31

Before finishing, check every plan step and acceptance criterion against the diff: each named file, CI job or workflow (e.g. .github/workflows/ci.yml, release.yml, scripts/*) must exist and be changed as specified. Reviewers must flag unchanged or missing files.
