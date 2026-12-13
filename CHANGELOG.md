# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Minimum Go version is now 1.25. Go 1.24 is out of support, and current
  grpc, x/net and x/crypto releases no longer build with it.

## [0.1.0] - 2026-05-10

### Added

- Initial Go SDK for the Hush Access Management service.
- `husham.Client` for fetching short-lived secrets via SPIFFE workload identity.
- Process-wide singleton accessor (`husham.GetClient`) and package-level helpers (`husham.GetSecret`, `husham.GetSecretField`).
- Makefile and CI workflow.
