# Changelog

## [0.3.0](https://github.com/likesavabutworse/iamsentry/compare/v0.2.0...v0.3.0) (2026-12-25)


### ⚠ BREAKING CHANGES

* **action:** require the path input instead of scanning the repository root

### Bug Fixes

* **action:** require the path input instead of scanning the repository root ([787a79a](https://github.com/likesavabutworse/iamsentry/commit/787a79a1d436f5668fb631f6bf6649e45d12ba14))
* clean single-file scan paths so suppression globs match ([787a79a](https://github.com/likesavabutworse/iamsentry/commit/787a79a1d436f5668fb631f6bf6649e45d12ba14))
* match annotation suppressions on the exact path before globbing ([787a79a](https://github.com/likesavabutworse/iamsentry/commit/787a79a1d436f5668fb631f6bf6649e45d12ba14))
* send policies to Access Analyzer as written, not re-encoded ([5efb4be](https://github.com/likesavabutworse/iamsentry/commit/5efb4bee69f052e47c181db55417283a485a7671))


### Performance Improvements

* run Access Analyzer checks for all objects concurrently under a shared call cap ([787a79a](https://github.com/likesavabutworse/iamsentry/commit/787a79a1d436f5668fb631f6bf6649e45d12ba14))


### Miscellaneous Chores

* release 0.2.0 ([38b5872](https://github.com/likesavabutworse/iamsentry/commit/38b5872a58b50dc009280eb0a1e0b69b38a8056e))
* release 0.3.0 ([05500aa](https://github.com/likesavabutworse/iamsentry/commit/05500aaa1a32dc163767fb4250dd462d0c4c7242))

## [0.2.0](https://github.com/likesavabutworse/iamsentry/compare/v0.1.0...v0.2.0) (2026-12-25)

### Features

* scan Crossplane IAM resources: Upbound `iam.aws.upbound.io` and `iam.aws.m.upbound.io` `Role`, `Policy`, `RolePolicy`, and classic `iam.aws.crossplane.io` `Role`, `Policy`, including `crossplane render` output ([bbc127e](https://github.com/likesavabutworse/iamsentry/commit/bbc127e550e1247ffd5de922aaa9752279ffafe9))

### Bug Fixes

* don't abort the scan on valid policy shapes; catch wildcard actions ([19bd664](https://github.com/likesavabutworse/iamsentry/commit/19bd6640479033d6e1887affc34248f9f5745988))
