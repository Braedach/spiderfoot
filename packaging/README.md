# Packaging

> **Inherited, not maintained.** This packaging came from the upstream project and is not built, tested or released by
> this fork. The supported deployment is the Compose stack in [`deploy/`](../deploy/README.md).

This directory contains all packaging and build files for SpiderFoot:

- snapcraft.yaml: Snap package definition
- spiderfoot.spec: RPM spec file
- spiderfoot.rb: Homebrew formula
- debian/: Debian packaging files (control, etc.)

All packaging automation and metadata should be kept here for maintainability.
