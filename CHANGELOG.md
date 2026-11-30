# Changelog

## 0.1.0

- Initial release: `composer-plugin-guard check` CLI and `Audit::run()` / `Policy::fromFile()` library API.
- Detects every locked `composer-plugin` and legacy `composer-installer` package (prod and dev) and compares it with a versioned allowlist policy.
- Flags `allow-plugins: true`, cross-vendor wildcards, missing/stale decisions, plugin type changes and new plugins against a committed baseline.
- Reports root scripts and custom repositories as separate review categories without printing script bodies or credentials.
- Stable rule IDs CPG001-CPG014; text, JSON and SARIF 2.1.0 output; report-only mode.
