# Changelog

## [0.2.0](https://github.com/likesavabutworse/iamsentry/compare/v0.1.0...v0.2.0) (2026-12-25)

### ⚠ BREAKING CHANGES

* **action:** the `path` input is now required and no longer defaults to `.`. Scanning a whole repository aborted on the first unrendered template or JSON-with-comments file; point `path` at rendered output instead. ([ba6ead0](https://github.com/likesavabutworse/iamsentry/commit/ba6ead02dfef5ff0ecd204e266349e83a162f352))


### Features

* scan Crossplane IAM resources: Upbound `iam.aws.upbound.io` and `iam.aws.m.upbound.io` `Role`, `Policy`, `RolePolicy`, and classic `iam.aws.crossplane.io` `Role`, `Policy`, including `crossplane render` output ([bbc127e](https://github.com/likesavabutworse/iamsentry/commit/bbc127e550e1247ffd5de922aaa9752279ffafe9))

### Bug Fixes

* send policies to Access Analyzer as written, not re-encoded ([5efb4be](https://github.com/likesavabutworse/iamsentry/commit/5efb4bee69f052e47c181db55417283a485a7671))
* **action:** require the `path` input instead of scanning the repository root ([ba6ead0](https://github.com/likesavabutworse/iamsentry/commit/ba6ead02dfef5ff0ecd204e266349e83a162f352))
* don't abort the scan on valid policy shapes; catch wildcard actions ([19bd664](https://github.com/likesavabutworse/iamsentry/commit/19bd6640479033d6e1887affc34248f9f5745988))
* clean single-file scan paths so suppression globs match ([a7f2887](https://github.com/likesavabutworse/iamsentry/commit/a7f2887f2a3552f83e1b43fb46cc2217da7f82be))
* match annotation suppressions on the exact path before globbing ([5d2ffc3](https://github.com/likesavabutworse/iamsentry/commit/5d2ffc3f4f6d7da4c4945687a54fada39c2c545f))

### Performance Improvements

* run Access Analyzer checks for all objects concurrently under a shared call cap ([55257d7](https://github.com/likesavabutworse/iamsentry/commit/55257d7e05479c2f51fef435e18e2851f79d93d1))
     
### Miscellaneous Chores

* release 0.2.0 ([38b5872](https://github.com/likesavabutworse/iamsentry/commit/38b5872a58b50dc009280eb0a1e0b69b38a8056e))
