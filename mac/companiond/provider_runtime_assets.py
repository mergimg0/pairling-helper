#!/usr/bin/env python3
"""Immutable source identities for staged provider runtime assets."""

from __future__ import annotations

from pathlib import Path


PROVIDER_RUNTIME_ASSETS = (
    (
        "claude_agent_sidecar.mjs",
        "a856e5f57198134a0f2e11b6e4ad70572575c6b6f61c27c2b0bb3bda7d41e63c",
    ),
    (
        "copilot_sdk_sidecar.mjs",
        "ad5dc04ec2eb9ca19f6f3bd3ee610e760c714c871145c91ab162a2ddaddd8905",
    ),
    (
        "qwen_sdk_sidecar.mjs",
        "bb9a8d82a02399b99e26fc05246788cc2fed0c4e0cd28d99713f79564b3a0cae",
    ),
    (
        "gemini-seatbelt.sb",
        "c7e33f2d243ec3d1579488aff4e7e437449322e4750aa0f53abf78f33b197425",
    ),
    (
        "omp_ask_extension.mjs",
        "63ddd5cb06c8e59327462b7270776c97a68dcd4100bd80c5334fde70ffdd9fd3",
    ),
)
PROVIDER_RUNTIME_ASSET_DIGESTS = dict(PROVIDER_RUNTIME_ASSETS)
PROVIDER_RUNTIME_ASSET_NAMES = tuple(PROVIDER_RUNTIME_ASSET_DIGESTS)
PROVIDER_RUNTIME_ASSET_RELATIVE_PATHS = tuple(
    f"{directory}/{name}"
    for directory in ("companiond/providers", "mac/companiond/providers")
    for name in PROVIDER_RUNTIME_ASSET_NAMES
)
PROVIDER_RUNTIME_ASSET_DIRECTORIES = frozenset(
    Path(relative).parent.as_posix()
    for relative in PROVIDER_RUNTIME_ASSET_RELATIVE_PATHS
)
