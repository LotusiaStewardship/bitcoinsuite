# Contributing

## Setup

Rust: `rust-toolchain.toml` pins the toolchain and installs it on first
`cargo` run. Set `CC=gcc-13` before building (host prerequisite, a system
package).

TypeScript: run `npm install` inside `chronik-client/`.

## Workflow

Test-first. Add a failing test, make it pass, then run the full contract
before reporting done.

Rust workspace:

```sh
cargo test --workspace
```

TypeScript client, inside `chronik-client/`:

```sh
npm test
```

Format Rust with `cargo fmt --check` before committing.

## Branches and commits

Branch from `master`, one logical change per branch. Commits are
conventional: `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, with an
optional scope. Changes land through pull requests; direct pushes to
`master` are not accepted.

## Before you commit

- [ ] `cargo test --workspace` passes
- [ ] `npm test` passes inside `chronik-client/` when its code changed
- [ ] New behaviour has a test that fails without the change
- [ ] Documentation updated per `docs/CONSTITUTION.md`

## Pull requests

- Push the card branch and open a PR into its target base: the feature branch
  when one exists, otherwise the default branch. The PR title carries the card
  key (`LOTU-12: <summary>`).
- PR CI must be green at the reviewed head; the review gate and the readiness
  check must pass before the owner reviews.
- The owner reviews and merges. Never push the default branch, merge, rebase a
  pushed branch, or force-push.

Small, reviewed for design before style. Version bumps and publishing are
release work and do not ride along on feature PRs.
