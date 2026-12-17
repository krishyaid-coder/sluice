from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sluice.config.schema import SluiceConfig

# Default tags for well-known MCP servers. Overlay with upstream.tool_tags.
# Unknown tools fall back to internal-write (permissive) with a warning at use.

DEFAULT_TOOL_TAGS: dict[str, dict[str, str]] = {
    "filesystem": {
        "read_file": "read",
        "read_text_file": "read",
        "read_media_file": "read",
        "read_multiple_files": "read",
        "list_directory": "read",
        "list_directory_with_sizes": "read",
        "search_files": "read",
        "get_file_info": "read",
        "write_file": "internal-write",
        "edit_file": "internal-write",
        "create_directory": "internal-write",
        "move_file": "internal-write",
        "delete_file": "irreversible",
    },
    "github": {
        "get_file_contents": "read",
        "get_file": "read",
        "list_commits": "read",
        "list_issues": "read",
        "list_pull_requests": "read",
        "search_code": "read",
        "search_issues": "read",
        "create_issue": "public-write",
        "create_pull_request": "public-write",
        "add_issue_comment": "public-write",
        "push_files": "public-write",
        "create_or_update_file": "public-write",
        "merge_pull_request": "irreversible",
        "delete_file": "irreversible",
    },
    "slack": {
        "slack_list_channels": "read",
        "slack_get_channel_history": "read",
        "conversations_list": "read",
        "conversations_history": "read",
        "slack_post_message": "public-write",
        "chat_postMessage": "public-write",
        "slack_add_reaction": "public-write",
        "chat_delete": "irreversible",
    },
    "memory": {
        "create_entities": "memory",
        "add_observations": "memory",
        "create_relations": "memory",
        "delete_entities": "memory",
        "delete_observations": "memory",
        "delete_relations": "memory",
        "write_note": "memory",
        "add_note": "memory",
        "store_memory": "memory",
        "search_nodes": "read",
        "open_nodes": "read",
        "read_graph": "read",
    },
    "postgres": {
        "query": "read",
        "list_tables": "read",
        "describe_table": "read",
        "execute": "internal-write",
        "insert": "internal-write",
        "update": "internal-write",
        "delete": "irreversible",
        "drop_table": "irreversible",
    },
}

UNTAGGED_FALLBACK = "internal-write"
MEMORY_TAG = "memory"


def is_memory_promotion(cfg: SluiceConfig, upstream: str | None, tool: str | None) -> bool:
    if upstream:
        for up in cfg.upstreams:
            if up.name == upstream and up.kind == "memory":
                return True
    return tool_tag(cfg, upstream, tool) == MEMORY_TAG


def tool_tag(cfg: SluiceConfig, upstream: str | None, tool: str | None) -> str:
    if not tool:
        return UNTAGGED_FALLBACK
    if upstream:
        for up in cfg.upstreams:
            if up.name == upstream and tool in up.tool_tags:
                return up.tool_tags[tool]
    catalog = DEFAULT_TOOL_TAGS.get(upstream or "", {})
    if tool in catalog:
        return catalog[tool]
    return UNTAGGED_FALLBACK
