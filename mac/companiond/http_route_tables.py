"""Declarative HTTP scope maps and exact-route dispatch tables.

Pure Python 3.12 stdlib data module paired with `http_router.py`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

HEALTH_READ: Final[frozenset[str]] = frozenset({"health:read"})
SESSIONS_READ: Final[frozenset[str]] = frozenset({"sessions:read"})
TRANSCRIPT_READ: Final[frozenset[str]] = frozenset({"transcript:read"})
FILES_READ: Final[frozenset[str]] = frozenset({"files:read"})
FILES_WRITE: Final[frozenset[str]] = frozenset({"files:write"})
FILES_DELETE: Final[frozenset[str]] = frozenset({"files:delete"})
FILES_UPLOAD: Final[frozenset[str]] = frozenset({"files:upload"})
MANIFEST_READ: Final[frozenset[str]] = frozenset({"manifest:read"})
PAIR_ADMIN: Final[frozenset[str]] = frozenset({"pair:admin"})
PROVIDER_CONTROL: Final[frozenset[str]] = frozenset({"provider:control"})
SESSION_SEND: Final[frozenset[str]] = frozenset({"session:send"})
SESSION_SIGNAL: Final[frozenset[str]] = frozenset({"session:signal"})
SESSION_SPAWN: Final[frozenset[str]] = frozenset({"session:spawn"})
WORKER_READ: Final[frozenset[str]] = frozenset({"worker:read"})
WORKER_CONTROL: Final[frozenset[str]] = frozenset({"worker:control"})
PUSH_MANAGE: Final[frozenset[str]] = frozenset({"push:manage"})
APPROVAL_DECIDE: Final[frozenset[str]] = frozenset({"approval:decide"})
LLM_ROUTE: Final[frozenset[str]] = frozenset({"llm:route"})

METHOD_EXACT_SCOPES: Final[dict[tuple[str, str], frozenset[str]]] = {
    ("POST", "/pair/bind-node"): HEALTH_READ,
    ("GET", "/pair/delegate-status"): PAIR_ADMIN,
    ("POST", "/pair/delegate-challenge"): PAIR_ADMIN,
    ("POST", "/pair/delegate-start"): PAIR_ADMIN,
    ("POST", "/pair/delegate-cancel"): PAIR_ADMIN,
    ("GET", "/pairdrop/files"): FILES_READ,
    ("POST", "/pairdrop/files"): FILES_WRITE,
    ("POST", "/pairdrop/folders"): FILES_WRITE,
    ("POST", "/pairdrop/files/batch-delete"): FILES_DELETE,
    ("GET", "/pairdrop/events"): FILES_READ,
    ("GET", "/pairdrop/events-stream"): FILES_READ,
    ("POST", "/pairdrop/maintenance/cleanup-partials"): FILES_WRITE,
    ("POST", "/pairdrop/uploads"): FILES_WRITE,
}

GET_VS_WRITE_SCOPES: Final[dict[str, tuple[frozenset[str], frozenset[str]]]] = {
    "/providers/visibility": (HEALTH_READ, PAIR_ADMIN),
    "/outbox/settings": (HEALTH_READ, FILES_WRITE),
    "/fileprovider/roots": (FILES_READ, FILES_WRITE),
    "/sentinel/preferences": (WORKER_READ, PAIR_ADMIN),
    "/session-btw": (TRANSCRIPT_READ, SESSION_SEND),
    "/onestream-handoff": (SESSIONS_READ, SESSION_SPAWN),
    "/prompt-presets": (MANIFEST_READ, FILES_WRITE),
}


def build_exact_scope_map() -> dict[str, frozenset[str]]:
    groups: tuple[tuple[frozenset[str], tuple[str, ...]], ...] = (
        (
            HEALTH_READ,
            (
                "/health",
                "/healthz",
                "/readyz",
                "/routez",
                "/power-state",
                "/provider-status",
                "/aperture-cli/status",
                "/aperture-cli/providers",
                "/aperture-cli/launch-contexts",
                "/push/status",
                "/push/history",
                "/safety/status",
                "/safety/events",
            ),
        ),
        (
            MANIFEST_READ,
            ("/manifest", "/commands", "/commands-stream", "/invocations", "/invocations-stream", "/tokens"),
        ),
        (frozenset({"files:read", "manifest:read"}), ("/personal-context",)),
        (frozenset({"sessions:read", "transcript:read"}), ("/status",)),
        (frozenset({"pair:admin", "files:delete"}), ("/sessions/delete-transcript",)),
        (
            PAIR_ADMIN,
            (
                "/sessions/remove",
                "/sentinel/snooze",
                "/sentinel/evaluate-now",
                "/safety/ack",
                "/safety/request-activation",
                "/safety/open-full-disk-access",
                "/safety/evidence-test",
                "/aperture-cli/open",
            ),
        ),
        (FILES_READ, ("/fileprovider/list", "/fileprovider/item", "/fileprovider/read")),
        (
            FILES_WRITE,
            (
                "/fileprovider/write",
                "/fileprovider/mkdir",
                "/fileprovider/delete",
                "/fileprovider/rename",
                "/compose/recordings/sync",
                "/outbox/drafts/sync",
                "/outbox/transcripts/clean",
                "/deepfield/observation",
            ),
        ),
        (
            frozenset({"files:read", "files:write", "llm:route"}),
            (
                "/outbox/think/turn",
                "/outbox/think/compare",
                "/outbox/think/merge",
                "/outbox/think/distill",
            ),
        ),
        (FILES_UPLOAD, ("/upload",)),
        (
            SESSION_SPAWN,
            ("/spawn-session", "/sessions/race/prepare", "/sessions/resume", "/sessions/handoff", "/sessions/review"),
        ),
        (LLM_ROUTE, ("/llm-route", "/llm-route-stream", "/prompt-helper/rewrite")),
        (PROVIDER_CONTROL, ("/session-control/v1/execute", "/session-control/v1/recover", "/provider-controls/execute")),
        (
            SESSIONS_READ,
            (
                "/session-control/v1/negotiate",
                "/session-control/v1/snapshot",
                "/session-control/v1/events",
                "/provider-controls/snapshot",
                "/provider-controls/stream",
                "/sessions-catalog",
                "/device-events",
                "/recent-projects",
                "/filesystem/directories",
                "/session-meta",
                "/activity",
                "/activity-stream",
                "/fleet/digest",
                "/notification-context",
                "/phone-tools/activity",
                "/screen-stream/sources",
                "/screen-stream/ws",
            ),
        ),
        (
            TRANSCRIPT_READ,
            (
                "/search",
                "/transcript",
                "/transcript-stream",
                "/session-live-events",
                "/session-events-v2",
                "/session-events-v2-raw",
                "/session-events-v2-content",
                "/agent-activity",
                "/agent-activity-stream",
                "/session-activity",
                "/session-process-log",
                "/terminal-stream",
                "/terminal-stream-diagnostics",
                "/terminal-surface-v2",
                "/terminal-surface-stream-v2",
                "/session-runtime-truth",
                "/session-runtime-truth-stream",
                "/terminal-workspace",
                "/terminal-workspace-stream",
                "/corpus",
            ),
        ),
        (WORKER_READ, ("/workers", "/worker-stats", "/sentinel/status", "/sentinel/events")),
        (WORKER_CONTROL, ("/worker-kill",)),
        (
            PUSH_MANAGE,
            (
                "/push/preferences",
                "/push/test",
                "/push/live-activity-token",
                "/push/live-activity-test",
                "/push/ptt-token",
            ),
        ),
        (APPROVAL_DECIDE, ("/push/permission/allow", "/push/permission/deny")),
        (
            SESSION_SEND,
            (
                "/push/reply",
                "/send-text",
                "/session-driver",
                "/answer-question",
                "/terminal-control",
                "/terminal-input",
                "/screen-stream/session",
            ),
        ),
        (SESSION_SIGNAL, ("/sigint", "/sigterm", "/session-process-stop")),
        (frozenset({"pairling-tools:run"}), ("/pairling-tools/run",)),
        (frozenset({"phone-tools:reverse"}), ("/phone-tools/availability", "/phone-tools/next", "/phone-tools/result")),
    )
    table: dict[str, frozenset[str]] = {}
    for scope_set, paths in groups:
        for route_path in paths:
            table[route_path] = scope_set
    return table


EXACT_SCOPES: Final[dict[str, frozenset[str]]] = build_exact_scope_map()


@dataclass(frozen=True, slots=True)
class ExactRouteTarget:
    method_name: str
    takes_query: bool = True
    track_live_stream: bool = False
    only_http_method: Literal["GET", "POST"] | None = None
    post_method_name: str | None = None
    extra_kwargs: tuple[tuple[str, object], ...] = ()


EXACT_DISPATCH_TABLE: Final[dict[str, ExactRouteTarget]] = {
    "/health": ExactRouteTarget("_handle_health"),
    "/power-state": ExactRouteTarget("_handle_power_state"),
    "/readyz": ExactRouteTarget("_handle_readyz"),
    "/routez": ExactRouteTarget("_handle_routez"),
    "/manifest": ExactRouteTarget("_handle_manifest"),
    "/pair/psk-claim-v2": ExactRouteTarget("_handle_pair_psk_claim_v2"),
    "/pair/psk-activate": ExactRouteTarget("_handle_pair_psk_activate"),
    "/pair/reauth-challenge": ExactRouteTarget("_handle_pair_reauth_challenge"),
    "/pair/reauth-claim": ExactRouteTarget("_handle_pair_reauth_claim"),
    "/pair/revoke": ExactRouteTarget("_handle_pair_revoke"),
    "/pair/rotate-token": ExactRouteTarget("_handle_pair_rotate_token"),
    "/pair/bind-node": ExactRouteTarget("_handle_pair_bind_node"),
    "/pair/delegate-challenge": ExactRouteTarget("_handle_pair_delegate_challenge"),
    "/pair/delegate-start": ExactRouteTarget("_handle_pair_delegate_start"),
    "/pair/delegate-status": ExactRouteTarget("_handle_pair_delegate_status"),
    "/pair/delegate-cancel": ExactRouteTarget("_handle_pair_delegate_cancel"),
    "/pair/knock": ExactRouteTarget("_handle_pair_knock", extra_kwargs=(("forced_transport", "tailnet"),)),
    "/pair/knock-status": ExactRouteTarget("_handle_pair_knock_status", extra_kwargs=(("local_control", False),)),
    "/healthz": ExactRouteTarget("_handle_healthz"),
    "/open": ExactRouteTarget("_handle_open"),
    "/sessions-catalog": ExactRouteTarget("_handle_sessions_catalog"),
    "/session-source-diagnostics": ExactRouteTarget("_handle_session_source_diagnostics"),
    "/recent-projects": ExactRouteTarget("_handle_recent_projects"),
    "/filesystem/directories": ExactRouteTarget("_handle_filesystem_directories"),
    "/fileprovider/roots": ExactRouteTarget(
        "_handle_fileprovider_get_roots", takes_query=False, post_method_name="_handle_fileprovider_post_roots"
    ),
    "/fileprovider/list": ExactRouteTarget("_handle_fileprovider_get_list"),
    "/fileprovider/item": ExactRouteTarget("_handle_fileprovider_get_item"),
    "/fileprovider/read": ExactRouteTarget("_handle_fileprovider_get_read"),
    "/fileprovider/write": ExactRouteTarget("_handle_fileprovider_post_write"),
    "/fileprovider/mkdir": ExactRouteTarget("_handle_fileprovider_post_mkdir"),
    "/fileprovider/delete": ExactRouteTarget("_handle_fileprovider_post_delete"),
    "/fileprovider/rename": ExactRouteTarget("_handle_fileprovider_post_rename", takes_query=False),
    "/transcript": ExactRouteTarget("_handle_transcript"),
    "/session-live-events": ExactRouteTarget("_handle_session_live_events", track_live_stream=True),
    "/session-events-v2": ExactRouteTarget("_handle_session_events_v2"),
    "/session-events-v2-raw": ExactRouteTarget("_handle_session_events_v2_raw"),
    "/session-events-v2-content": ExactRouteTarget("_handle_session_events_v2_content"),
    "/device-events": ExactRouteTarget("_handle_device_events"),
    "/transcript-stream": ExactRouteTarget("_handle_transcript_stream"),
    "/terminal-stream": ExactRouteTarget("_handle_terminal_stream"),
    "/terminal-stream-diagnostics": ExactRouteTarget("_handle_terminal_stream_diagnostics"),
    "/terminal-surface-v2": ExactRouteTarget("_handle_terminal_surface_v2"),
    "/terminal-surface-stream-v2": ExactRouteTarget("_handle_terminal_surface_stream_v2"),
    "/session-runtime-truth": ExactRouteTarget("_handle_session_runtime_truth"),
    "/session-runtime-truth-stream": ExactRouteTarget("_handle_session_runtime_truth_stream"),
    "/terminal-workspace": ExactRouteTarget("_handle_terminal_workspace"),
    "/terminal-workspace-stream": ExactRouteTarget("_handle_terminal_workspace_stream", track_live_stream=True),
    "/terminal-control": ExactRouteTarget("_handle_terminal_control"),
    "/terminal-input": ExactRouteTarget("_handle_terminal_input"),
    "/screen-stream/sources": ExactRouteTarget("_handle_screen_stream_sources"),
    "/screen-stream/session": ExactRouteTarget("_handle_screen_stream_session"),
    "/screen-stream/ws": ExactRouteTarget("_handle_screen_stream_ws_notice"),
    "/corpus": ExactRouteTarget("_handle_corpus"),
    "/session-meta": ExactRouteTarget("_handle_session_meta"),
    "/personal-context": ExactRouteTarget("_handle_personal_context"),
    "/prompt-presets": ExactRouteTarget("_handle_prompt_presets_list", post_method_name="_handle_prompt_preset_write"),
    "/llm-route": ExactRouteTarget("_handle_llm_route"),
    "/llm-route-stream": ExactRouteTarget("_handle_llm_route_stream"),
    "/pairling-tools/run": ExactRouteTarget("_handle_pairling_tools_run"),
    "/phone-tools/activity": ExactRouteTarget("_handle_phone_tools_activity"),
    "/phone-tools/availability": ExactRouteTarget("_handle_phone_tools_availability"),
    "/phone-tools/next": ExactRouteTarget("_handle_phone_tools_next"),
    "/phone-tools/result": ExactRouteTarget("_handle_phone_tools_result"),
    "/worker-stats": ExactRouteTarget("_handle_worker_stats"),
    "/push/status": ExactRouteTarget("_handle_push_status"),
    "/push/history": ExactRouteTarget("_handle_push_history"),
    "/push/preferences": ExactRouteTarget("_handle_push_preferences"),
    "/push/test": ExactRouteTarget("_handle_push_test"),
    "/push/permission/allow": ExactRouteTarget("_handle_push_permission_allow"),
    "/push/permission/deny": ExactRouteTarget("_handle_push_permission_deny"),
    "/push/reply": ExactRouteTarget("_handle_push_reply"),
    "/deepfield/observation": ExactRouteTarget("_handle_deepfield_observation"),
    "/sessions/race/prepare": ExactRouteTarget("_handle_race_prepare"),
    "/sessions/resume": ExactRouteTarget("_handle_sessions_resume"),
    "/sessions/handoff": ExactRouteTarget("_handle_sessions_handoff"),
    "/sessions/review": ExactRouteTarget("_handle_sessions_review"),
    "/prompt-helper/rewrite": ExactRouteTarget("_handle_prompt_helper_rewrite"),
    "/push/live-activity-token": ExactRouteTarget("_handle_push_live_activity_token"),
    "/push/live-activity-test": ExactRouteTarget("_handle_push_live_activity_test"),
    "/push/ptt-token": ExactRouteTarget("_handle_push_ptt_token"),
    "/sentinel/status": ExactRouteTarget("_handle_sentinel_status"),
    "/sentinel/preferences": ExactRouteTarget("_handle_sentinel_preferences"),
    "/sentinel/snooze": ExactRouteTarget("_handle_sentinel_snooze"),
    "/sentinel/evaluate-now": ExactRouteTarget("_handle_sentinel_evaluate_now"),
    "/sentinel/events": ExactRouteTarget("_handle_sentinel_events"),
    "/workstate-feed": ExactRouteTarget("_handle_workstate_feed"),
    "/model-status": ExactRouteTarget("_handle_model_status"),
    "/substrate-status": ExactRouteTarget("_handle_substrate_status"),
    "/substrate-feed": ExactRouteTarget("_handle_substrate_feed"),
    "/workers": ExactRouteTarget("_handle_workers"),
    "/fleet/digest": ExactRouteTarget("_handle_fleet_digest"),
    "/notification-context": ExactRouteTarget("_handle_notification_context"),
    "/activity": ExactRouteTarget("_handle_activity"),
    "/activity-stream": ExactRouteTarget("_handle_activity_stream"),
    "/agent-activity": ExactRouteTarget("_handle_agent_activity"),
    "/agent-activity-stream": ExactRouteTarget("_handle_agent_activity_stream"),
    "/safety/status": ExactRouteTarget("_handle_safety_status"),
    "/safety/events": ExactRouteTarget("_handle_safety_events"),
    "/safety/ack": ExactRouteTarget("_handle_safety_ack"),
    "/safety/request-activation": ExactRouteTarget("_handle_safety_request_activation"),
    "/safety/open-full-disk-access": ExactRouteTarget("_handle_safety_open_full_disk_access"),
    "/safety/evidence-test": ExactRouteTarget("_handle_safety_evidence_test"),
    "/aperture-cli/status": ExactRouteTarget("_handle_aperture_cli_status"),
    "/aperture-cli/providers": ExactRouteTarget("_handle_aperture_cli_providers"),
    "/aperture-cli/launch-contexts": ExactRouteTarget("_handle_aperture_cli_launch_contexts"),
    "/aperture-cli/open": ExactRouteTarget("_handle_aperture_cli_open"),
    "/mirror/status": ExactRouteTarget("_handle_mirror_status"),
    "/mirror/projects": ExactRouteTarget("_handle_mirror_projects"),
    "/mirror/conflicts": ExactRouteTarget("_handle_mirror_conflicts"),
    "/mirror/flush": ExactRouteTarget("_handle_mirror_flush"),
    "/mirror/resume": ExactRouteTarget("_handle_mirror_resume"),
    "/worker-kill": ExactRouteTarget("_handle_worker_kill"),
    "/spawn-session": ExactRouteTarget("_handle_spawn_session"),
    "/onestream-handoff": ExactRouteTarget("_handle_onestream_handoff"),
    "/compose/recordings/sync": ExactRouteTarget("_handle_compose_recording_sync", takes_query=False),
    "/outbox/settings": ExactRouteTarget("_handle_outbox_settings", takes_query=False),
    "/outbox/drafts/sync": ExactRouteTarget("_handle_outbox_draft_sync", takes_query=False),
    "/outbox/transcripts/clean": ExactRouteTarget("_handle_outbox_transcript_clean", takes_query=False),
    "/outbox/think/turn": ExactRouteTarget("_handle_outbox_think_turn", takes_query=False),
    "/outbox/think/compare": ExactRouteTarget("_handle_outbox_think_compare", takes_query=False),
    "/outbox/think/merge": ExactRouteTarget("_handle_outbox_think_merge", takes_query=False),
    "/outbox/think/distill": ExactRouteTarget("_handle_outbox_think_distill", takes_query=False),
    "/send-text": ExactRouteTarget("_handle_send_text"),
    "/session-driver": ExactRouteTarget("_handle_session_driver"),
    "/answer-question": ExactRouteTarget("_handle_answer_question"),
    "/session-btw": ExactRouteTarget("_handle_session_btw_get", post_method_name="_handle_session_btw_post"),
    "/session-activity": ExactRouteTarget("_handle_session_activity"),
    "/session-process-log": ExactRouteTarget("_handle_session_process_log"),
    "/session-process-stop": ExactRouteTarget("_handle_session_process_stop", only_http_method="POST"),
    "/sigint": ExactRouteTarget("_handle_sigint"),
    "/sigterm": ExactRouteTarget("_handle_sigterm"),
    "/tokens": ExactRouteTarget("_handle_tokens"),
    "/upload": ExactRouteTarget("_handle_upload"),
    "/turn-state-stream": ExactRouteTarget("_handle_turn_state_stream"),
    "/commands": ExactRouteTarget("_handle_commands"),
    "/commands-stream": ExactRouteTarget("_handle_commands_stream"),
    "/invocations": ExactRouteTarget("_handle_invocations"),
    "/invocations-stream": ExactRouteTarget("_handle_invocations_stream"),
    "/provider-status": ExactRouteTarget("_handle_provider_status"),
    "/provider-controls/snapshot": ExactRouteTarget("_handle_provider_controls_snapshot", only_http_method="GET"),
    "/provider-controls/stream": ExactRouteTarget("_handle_provider_controls_stream", only_http_method="GET"),
    "/provider-controls/execute": ExactRouteTarget("_handle_provider_controls_execute"),
    "/providers/visibility": ExactRouteTarget(
        "_handle_providers_visibility_get", post_method_name="_handle_providers_visibility_post"
    ),
    "/status": ExactRouteTarget("_handle_status"),
    "/pickers/resume": ExactRouteTarget("_handle_pickers_resume"),
    "/pickers/resume/preview": ExactRouteTarget("_handle_pickers_resume_preview"),
    "/pickers/permissions": ExactRouteTarget("_handle_pickers_permissions"),
    "/pickers/hooks": ExactRouteTarget("_handle_pickers_hooks"),
    "/pickers/memory": ExactRouteTarget("_handle_pickers_memory"),
    "/pickers/mcp": ExactRouteTarget("_handle_pickers_mcp"),
    "/search": ExactRouteTarget("_handle_search"),
}

ROUTEZ_PATH: Final[str] = "/routez"
PAIR_START_PATH: Final[str] = "/pair/start"
PAIR_BIND_NODE_PATH: Final[str] = "/pair/bind-node"
LOCAL_CONTROL_GET_DISPATCH: Final[dict[str, tuple[str, tuple[tuple[str, object], ...]]]] = {
    "/routez": ("_handle_routez", ()),
    "/local/status": ("_handle_local_status", ()),
    "/local/station": ("_handle_local_station", ()),
    "/local/events": ("_handle_local_events", ()),
    "/local/pair/knocks": ("_handle_local_pair_knocks", ()),
    "/local/pair/knock-status": ("_handle_pair_knock_status", (("local_control", True),)),
}
LOCAL_CONTROL_POST_DISPATCH: Final[dict[str, tuple[str, tuple[tuple[str, object], ...]]]] = {
    "/pair/start": ("_handle_pair_start", ()),
    "/local/pair/knock-ingest": ("_handle_pair_knock", (("forced_transport", "bonjour"),)),
    "/local/pair/knock-approve": ("_handle_local_pair_knock_approve", ()),
    "/local/pair/knock-reject": ("_handle_local_pair_knock_reject", ()),
    "/local/devices/revoke": ("_handle_local_devices_revoke", ()),
    "/local/devices/rename": ("_handle_local_devices_rename", ()),
    "/local/approvals/allow": ("_handle_push_permission_allow", ()),
    "/local/approvals/deny": ("_handle_push_permission_deny", ()),
    "/local/safety/evidence-test": ("_handle_safety_evidence_test", ()),
    "/local/safety/ack": ("_handle_safety_ack", ()),
    "/local/pairdrop/import": ("_handle_local_pairdrop_import", ()),
    "/local/screen-stream/stop": ("_handle_local_screen_stream_stop", ()),
    "/session-driver/local": ("_handle_session_driver_local", ()),
}
LOCAL_FILEPROVIDER_ROOTS_PATH: Final[str] = "/local/fileprovider/roots"

INTERNAL_DISPATCH_TABLE: Final[dict[str, str]] = {
    "/internal/session-register": "_handle_internal_session_register",
    "/internal/session-heartbeat": "_handle_internal_session_heartbeat",
    "/internal/session-close": "_handle_internal_session_close",
    "/internal/active-sessions": "_handle_internal_active_sessions",
    "/internal/permission-request": "_handle_internal_permission_request",
    "/internal/stream-open": "_handle_internal_stream_open",
    "/internal/screen-stream-auth": "_handle_internal_screen_stream_auth",
}

COMPOSE_SYNC_PATHS: Final[frozenset[str]] = frozenset(
    {
        "/compose/recordings/sync",
        "/outbox/drafts/sync",
        "/outbox/transcripts/clean",
        "/outbox/think/turn",
        "/outbox/think/compare",
        "/outbox/think/merge",
        "/outbox/think/distill",
    }
)
