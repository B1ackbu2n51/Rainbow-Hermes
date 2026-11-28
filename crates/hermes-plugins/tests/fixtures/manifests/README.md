# Upstream plugin.yaml fixtures (WP-2.1)

All **107** `plugin.yaml` manifests from the upstream Hermes agent, copied verbatim
(manifests only — no Python sources), preserving the `<category>/<name>/plugin.yaml`
directory structure.

- Source: `<upstream-hermes-agent>/plugins` (upstream repo, read-only)
- Copy date: 2026-11-08
- Categories present: browser, computer_use, config_backends, cron_providers, dashboard_auth,
  delegation, disk-cleanup, google_meet, image_gen, memory, model-providers, platforms,
  security-guidance, teams_pipeline, video_gen, web

Note: upstream `plugins/context_engine/` contains no plugin.yaml manifests (only the package
`__init__.py`), so it is absent here; the ContextEngine kind is covered by synthetic tests.
