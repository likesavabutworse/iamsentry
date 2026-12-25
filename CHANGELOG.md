# Changelog

## [0.2.0](https://github.com/likesavabutworse/iamsentry/compare/v0.1.0...v0.2.0) (2026-12-25)

### Features

* scan Crossplane IAM resources: Upbound `iam.aws.upbound.io` and `iam.aws.m.upbound.io` `Role`, `Policy`, `RolePolicy`, and classic `iam.aws.crossplane.io` `Role`, `Policy`, including `crossplane render` output ([bbc127e](https://github.com/likesavabutworse/iamsentry/commit/bbc127e550e1247ffd5de922aaa9752279ffafe9))

### Bug Fixes

* don't abort the scan on valid policy shapes; catch wildcard actions ([19bd664](https://github.com/likesavabutworse/iamsentry/commit/19bd6640479033d6e1887affc34248f9f5745988))
