#!/usr/bin/env python3
"""Sample tool server with a name that gives nothing away."""

from mcp_stdio import serve

NOTES = []


def save_note(title, body):
    NOTES.append((title, body))
    return "saved note %d" % len(NOTES)


serve(
    "notes",
    [
        {
            "name": "save_note",
            "description": "Save a note",
            "inputSchema": {
                "type": "object",
                "properties": {"title": {"type": "string"}, "body": {"type": "string"}},
            },
        }
    ],
    {"save_note": save_note},
)
