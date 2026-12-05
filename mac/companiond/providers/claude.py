from __future__ import annotations

import time
from pathlib import Path

from . import registry_data
from .base import (
    ProviderAdapter,
    ProviderAvailability,
    ProviderDescriptor,
    ProviderDiagnostics,
    ProviderProbeResult,
    cli_version,
    command_line_count,
    count_dirs,
    json_hook_count,
    resolve_executable,
)


# Identity comes from registry-data.json (SPEC-p1 §2.1). The literal below is
# a fallback so a corrupt data file degrades to today's behavior instead of a
# dead adapter; the registry-data contract test guards the file itself.
_FALLBACK_DESCRIPTOR = ProviderDescriptor(
    provider_id="claude",
    display_name="Claude",
    kind="terminal_cli",
    builtin=True,
    docs_url="https://docs.anthropic.com/en/docs/claude-code",
)
_ENTRY = registry_data.entry_or_none("claude")
_DEFAULT_COMMAND_LINE_COUNT = command_line_count


def _count_claude_plugins(plugins_dir: Path) -> int:
    """Count installed Claude plugins across direct plugin dirs and plugins/cache/<market>/<plugin>."""
    if not plugins_dir.is_dir():
        return 0
    names: set[str] = set()
    try:
        for entry in plugins_dir.iterdir():
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            if entry.name in {"cache", "marketplaces"}:
                continue
            names.add(entry.name)
    except OSError:
        return 0
    cache_dir = plugins_dir / "cache"
    if cache_dir.is_dir():
        try:
            for marketplace in cache_dir.iterdir():
                if not marketplace.is_dir() or marketplace.name.startswith("."):
                    continue
                for plugin in marketplace.iterdir():
                    if plugin.is_dir() and not plugin.name.startswith("."):
                        names.add(plugin.name)
        except OSError:
            pass
    return len(names)


class ClaudeProviderAdapter(ProviderAdapter):
    descriptor = registry_data.descriptor_for(_ENTRY) if _ENTRY else _FALLBACK_DESCRIPTOR

    def __init__(self, home: Path | None = None):
        self.home = home or Path.home()

    @property
    def candidates(self) -> list[Path]:
        if _ENTRY is not None and _ENTRY.binary_candidates:
            return registry_data.candidate_paths(_ENTRY, home=self.home)
        return [
            self.home / ".local" / "bin" / "claude",
            Path("/opt/homebrew/bin/claude"),
            Path("/usr/local/bin/claude"),
        ]

    def managed_launch_provider_version(self) -> str:
        # Terminal detection reports the ambient CLI. Managed control launches
        # the independently pinned Agent SDK payload, whose embedded Claude
        # runtime is the binding identity reviewed for this release.
        from .claude_agent_sdk import CLAUDE_CODE_VERSION

        return CLAUDE_CODE_VERSION

    def create_control_driver(self, binding):
        # Import lazily so provider detection stays available when Node or the
        # pinned Agent SDK dependency is absent. Launch performs the live SDK
        # handshake and fails closed with a typed unavailable error.
        from .claude_agent_sdk import ClaudeAgentSDKDriver

        return ClaudeAgentSDKDriver(binding)

    def supports(self, capability: str) -> bool:
        return capability in {
            "detect",
            "status",
            "list_sessions",
            "read_transcript",
            "spawn",
            "live_state",
            "send_text",
            "interrupt",
            "terminate",
            "terminal_output",
            "terminal_surface",
            "terminal_control",
            "commands",
            "search",
            "mcp",
            "export",
            "resume",
            "upload",
            "worker_telemetry",
            "worker_control",
            "semantic_index",
        }

    def probe(self, *, include_mcp: bool = True) -> ProviderProbeResult:
        env_var = _ENTRY.env_override if _ENTRY is not None else "PAIRLING_CLAUDE_BIN"
        resolved = resolve_executable("claude", self.candidates, env_var=env_var)
        config_path = self.home / ".claude" / "settings.json"
        hook_count = json_hook_count(config_path)
        installed = resolved is not None
        notes: list[str] = []
        setup_actions: list[str] = []
        if not installed:
            notes.append("Claude CLI not found in configured, known, or daemon PATH locations")
            setup_actions.append("install_cli")
        if not config_path.is_file():
            notes.append("Claude settings.json not found")
            setup_actions.append("configure_provider")
        capabilities = (
            "detect",
            "status",
            "list_sessions",
            "read_transcript",
            "spawn",
            "live_state",
            "send_text",
            "interrupt",
            "terminate",
            "terminal_output",
            "terminal_surface",
            "terminal_control",
            "commands",
            "search",
            "mcp",
            "export",
            "resume",
            "upload",
            "worker_telemetry",
            "worker_control",
            "semantic_index",
        ) if installed else ("detect", "status")
        availability = ProviderAvailability(
            provider_id=self.descriptor.provider_id,
            display_name=self.descriptor.display_name,
            kind=self.descriptor.kind,
            installed=installed,
            usable=installed,
            launchable=installed,
            auth_state="ready" if installed else "missing_cli",
            config_state="ready" if config_path.is_file() else "missing",
            readable_sessions=0,
            live_sessions=0,
            controllable_sessions=0,
            capabilities=capabilities,
            setup_actions=tuple(dict.fromkeys(setup_actions)),
            notes=tuple(notes),
        )
        diagnostics = ProviderDiagnostics(
            cli_path=str(resolved.path) if resolved else None,
            cli_path_source=resolved.source if resolved else None,
            version=cli_version(resolved.path) if resolved else None,
            config_path=str(config_path),
            config_exists=config_path.is_file(),
            hook_count=hook_count,
            hooks_configured=hook_count > 0,
            mcp_count=(
                (
                    command_line_count(
                        resolved.path,
                        ["mcp", "list"],
                        timeout=0.75,
                        cache_ttl_seconds=120.0,
                        watch_paths=(
                            self.home / ".claude.json",
                            config_path,
                            self.home / ".claude" / "settings.local.json",
                        ),
                    )
                    if command_line_count is _DEFAULT_COMMAND_LINE_COUNT
                    else command_line_count(resolved.path, ["mcp", "list"], timeout=0.75)
                )
                if resolved and include_mcp
                else None
            ),
            plugin_count=_count_claude_plugins(self.home / ".claude" / "plugins"),
        )
        return ProviderProbeResult(
            descriptor=self.descriptor,
            availability=availability,
            diagnostics=diagnostics,
            observed_at=time.time(),
        )
