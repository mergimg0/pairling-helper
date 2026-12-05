from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import threading

from . import registry_data
from .base import (
    ProviderAdapter,
    ProviderDescriptor,
    failed_probe,
    normalize_provider_id,
    register_probe_cache_clear_hook,
)
from .controls import (
    ProviderControlBinding,
    ProviderControlDriver,
    control_driver_for_adapter,
)
from .acp import AcpProviderAdapter
from .acp_profiles import ACTIVE_ACP_PROVIDER_IDS
from .antigravity import AntigravityProviderAdapter
from .claude import ClaudeProviderAdapter
from .codex import CodexProviderAdapter
from .copilot import CopilotProviderAdapter
from .droid import FactoryDroidProviderAdapter
from .external import RecognizedProviderAdapter
from .hermes import HermesProviderAdapter
from .opencode import OpenCodeProviderAdapter
from .openhands import OpenHandsProviderAdapter
from .qwen import QwenCodeProviderAdapter
from .omp import OmpProviderAdapter
from .operations import provider_has_release_membership


# Provider-specific adapters take precedence when a provider also exposes ACP.
# Registry depth alone never promotes a detection adapter into a session or
# control source.
_DIRECT_ADAPTER_IDS = {
    "antigravity",
    "claude",
    "codex",
    "copilot",
    "droid",
    "hermes_agent",
    "omp",
    "opencode",
    "openhands",
    "qwen_code",
}
_SPECIALIZED_ADAPTER_IDS = _DIRECT_ADAPTER_IDS | set(ACTIVE_ACP_PROVIDER_IDS)

_REGISTRY_CACHE_LOCK = threading.Lock()
_REGISTRY_CACHE_MAX_ENTRIES = 16
# (home_str, data_path_str, mtime_ns) -> (adapters, by_id, ids, descriptors, session_capable)
_REGISTRY_CACHE: dict[
    tuple[str, str, int | None],
    tuple[
        tuple[ProviderAdapter, ...],
        dict[str, ProviderAdapter],
        frozenset[str],
        tuple[ProviderDescriptor, ...],
        frozenset[str],
    ],
] = {}


def _clear_registry_cache_for_tests() -> None:
    with _REGISTRY_CACHE_LOCK:
        _REGISTRY_CACHE.clear()


register_probe_cache_clear_hook(_clear_registry_cache_for_tests)


def _registry_bundle(home: Path | None = None):
    resolved_home = str(home) if home is not None else str(Path.home())
    data_path = registry_data.registry_data_path()
    try:
        mtime_ns: int | None = data_path.stat().st_mtime_ns
    except OSError:
        mtime_ns = None
    cache_key = (resolved_home, str(data_path), mtime_ns)
    with _REGISTRY_CACHE_LOCK:
        cached = _REGISTRY_CACHE.get(cache_key)
        if cached is not None:
            return cached

    built: list[ProviderAdapter] = [
        AntigravityProviderAdapter(home=home),
        ClaudeProviderAdapter(home=home),
        CodexProviderAdapter(home=home),
        CopilotProviderAdapter(home=home),
        FactoryDroidProviderAdapter(home=home),
        HermesProviderAdapter(home=home),
        OmpProviderAdapter(home=home),
        OpenCodeProviderAdapter(home=home),
        OpenHandsProviderAdapter(home=home),
        QwenCodeProviderAdapter(home=home),
    ]
    for entry in registry_data.load_entries(path=data_path):
        if entry.provider_id in _DIRECT_ADAPTER_IDS:
            continue
        if entry.provider_id in ACTIVE_ACP_PROVIDER_IDS:
            built.append(AcpProviderAdapter(entry, home=home))
            continue
        built.append(RecognizedProviderAdapter(entry, home=home))
    adapters_tuple = tuple(built)
    by_id = {adapter.descriptor.provider_id: adapter for adapter in adapters_tuple}
    ids = frozenset(by_id)
    descriptors = tuple(adapter.descriptor for adapter in adapters_tuple)
    session_capable = frozenset(
        adapter.descriptor.provider_id
        for adapter in adapters_tuple
        if not isinstance(adapter, RecognizedProviderAdapter)
        and adapter.descriptor.adapter_depth in {"deep", "standard"}
        and provider_has_release_membership(adapter.descriptor.provider_id)
    )
    bundle = (adapters_tuple, by_id, ids, descriptors, session_capable)
    with _REGISTRY_CACHE_LOCK:
        if len(_REGISTRY_CACHE) >= _REGISTRY_CACHE_MAX_ENTRIES:
            _REGISTRY_CACHE.pop(next(iter(_REGISTRY_CACHE)), None)
        _REGISTRY_CACHE[cache_key] = bundle
    return bundle


def provider_adapters(home: Path | None = None) -> list[ProviderAdapter]:
    return list(_registry_bundle(home=home)[0])


def provider_ids() -> set[str]:
    return set(_registry_bundle()[2])


def provider_descriptors() -> list[ProviderDescriptor]:
    return list(_registry_bundle()[3])


def known_provider_ids() -> set[str]:
    return set(_SPECIALIZED_ADAPTER_IDS) | set(_registry_bundle()[2])


def session_capable_provider_ids() -> set[str]:
    """Return only providers backed by a provider-specific adapter.

    A registry row and its adapter-depth label are descriptive metadata, not a
    grant of session access or control.
    """
    return set(_registry_bundle()[4])


def get_provider(provider_id: str, home: Path | None = None) -> ProviderAdapter | None:
    wanted = normalize_provider_id(provider_id)
    return _registry_bundle(home=home)[1].get(wanted)


def get_control_driver(
    binding: ProviderControlBinding,
    home: Path | None = None,
) -> ProviderControlDriver | None:
    adapter = get_provider(binding.provider_id, home=home)
    if adapter is None:
        return None
    return control_driver_for_adapter(adapter, binding)


def iter_providers(provider_filter: str = "all", home: Path | None = None) -> list[ProviderAdapter]:
    provider_filter = normalize_provider_id(provider_filter or "all")
    adapters, by_id, _, _, _ = _registry_bundle(home=home)
    if provider_filter == "all":
        return list(adapters)
    match = by_id.get(provider_filter)
    return [match] if match is not None else []


def _probe_single(adapter: ProviderAdapter, *, include_slow_diagnostics: bool = True):
    try:
        if not include_slow_diagnostics and isinstance(
            adapter, (ClaudeProviderAdapter, CodexProviderAdapter)
        ):
            return adapter.probe(include_mcp=False)
        return adapter.probe()
    except Exception as exc:
        return failed_probe(adapter.descriptor, exc)


def probe_all(
    provider_filter: str = "all",
    home: Path | None = None,
    *,
    include_slow_diagnostics: bool = True,
):
    adapters = iter_providers(provider_filter=provider_filter, home=home)
    if len(adapters) <= 1:
        return [
            _probe_single(adapter, include_slow_diagnostics=include_slow_diagnostics)
            for adapter in adapters
        ]
    workers = min(8, len(adapters))
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="pairling-probe") as pool:
        return list(
            pool.map(
                lambda adapter: _probe_single(
                    adapter,
                    include_slow_diagnostics=include_slow_diagnostics,
                ),
                adapters,
            )
        )
