#!/usr/bin/env python3
"""
Nullcone MCP server for the Claude Code plugin: six threat-lookup tools over stdio.

Standard library only, so there is nothing to install. It talks to one host, nullcone.ai, and
needs no account or key. Until 0.1.18 it needed `pip install mcp`, and without that package the
tools were missing.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "0.1.23"
_API_URL = os.getenv("NULLCONE_API_URL", "https://nullcone.ai/api").rstrip("/")
_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
_USERINFO = re.compile(r"^([a-z][a-z0-9+.-]*://)[^/?#]*@", re.I)

IOC_TYPES = ["ip", "domain", "url", "hash_md5", "hash_sha1", "hash_sha256", "email", "yara", "mutex",
             "filepath", "asn", "ja3", "imphash", "cve", "prompt", "skill"]

INSTRUCTIONS = (
    "Nullcone is a free list of known-malicious addresses, files, packages and AI skills. This plugin's "
    "hook already checks commands and web requests. Use lookup_ioc when the user asks about an address, "
    "file hash, package or CVE, or before relying on one they do not know.\n"
    "Reading a result: if found is true, likely_false_positive is false and tier is not \"unverified\", "
    "tell the user it is known bad. If tier is \"unverified\", say the evidence is weak. found: false means "
    "nobody has listed it, not that it is safe.\n"
    "Call submit_ioc only when the user asks to report something: reports are public."
)


class ToolError(Exception):
    """A problem to explain to the model in plain words."""


# --- API -------------------------------------------------------------------

def _api(path: str, params: dict | None = None, body: dict | None = None):
    url = _API_URL + path + ("?" + urllib.parse.urlencode(params) if params else "")
    headers = {"User-Agent": f"nullcone-claude-code-plugin/{VERSION}"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        if e.code == 429:
            raise ToolError("Nullcone's rate limit was reached. Wait a minute, then try again.")
        detail = ""
        try:
            detail = json.dumps(json.loads(e.read()).get("detail", ""))[:400]
        except (ValueError, AttributeError, OSError):
            pass
        if 400 <= e.code < 500:
            raise ToolError(f"Nullcone rejected the request ({e.code}): {detail or 'no reason given'}")
        raise ToolError(f"Nullcone had a server error ({e.code}). Nothing was checked; try again later.")
    except (urllib.error.URLError, OSError):
        raise ToolError("Could not reach nullcone.ai. Nothing was checked; check the network connection.")
    except ValueError:
        raise ToolError("Nullcone returned an answer that could not be read. Nothing was checked.")


def _when(stamp) -> str | None:
    """API times are [microseconds]; a date is shorter and readable."""
    try:
        micros = stamp[0] if isinstance(stamp, list) else stamp
        return datetime.fromtimestamp(micros / 1e6, timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, IndexError, OverflowError, OSError):
        return None


def _row(sig: dict) -> dict:
    """Only the fields that help a decision: lists of these are read by the model."""
    out = {
        "type": sig.get("ioc_type"),
        "value": sig.get("value"),
        "family": sig.get("family_name"),
        "severity": sig.get("severity"),
        "tier": sig.get("confidence_tier"),
        "tags": sig.get("tags"),
        "first_seen": _when(sig.get("first_seen")),
        "last_seen": _when(sig.get("last_seen")),
        "likely_false_positive": bool(sig.get("is_likely_fp")),
    }
    if sig.get("fp_reason"):
        out["false_positive_reason"] = sig["fp_reason"]
    return out


# --- Tools -----------------------------------------------------------------

def lookup_ioc(value: str) -> dict:
    value = _USERINFO.sub(r"\1", value.strip())     # never send a login written into a URL
    if not value:
        raise ToolError("value is empty. Give one address, file hash, package or CVE id.")
    sig = _api("/v1/ioc", {"value": value})
    return {"found": True, **_row(sig)} if sig else {"found": False, "value": value}


def recent_threats(limit: int = 20, min_severity: int = 5) -> dict:
    rows = _api("/v1/threats", {"limit": limit, "min_severity": min_severity}) or []
    return {"threats": [_row(r) for r in rows]}


def search_by_type(ioc_type: str, limit: int = 20, min_severity: int = 0) -> dict:
    rows = _api("/v1/threats", {"ioc_type": ioc_type, "limit": limit, "min_severity": min_severity}) or []
    return {"threats": [_row(r) for r in rows]}


def poll_since(last_id: int = 0, batch_size: int = 50, min_severity: int = 0) -> dict:
    got = _api(f"/v1/threats/since/{last_id}", {"batch_size": batch_size, "min_severity": min_severity}) or {}
    return {"threats": [_row(r) for r in got.get("signatures", [])], "next_id": got.get("next_id", last_id)}


def get_stats() -> dict:
    stats = _api("/v1/stats") or {}
    return {k: stats[k] for k in ("total_signatures", "total_families") if k in stats}


def submit_ioc(ioc_type: str, value: str, severity: int = 5, confidence: int = 70, context: str = "",
               tags: str = "", family_hint: str = "") -> dict:
    value = value.strip()
    if _USERINFO.match(value):
        raise ToolError("The URL contains a login. Reports are public: remove it and submit again.")
    body = {
        "ioc_type": ioc_type, "value": value, "severity": severity, "confidence": confidence,
        "context": context, "tags": [t.strip() for t in tags.split(",") if t.strip()],
        "source": "claude-code-plugin",
    }
    if family_hint:
        body["family_hint"] = family_hint
    got = _api("/v1/ioc", body=body)
    if got is None:
        raise ToolError("Nullcone could not accept the report. Nothing was submitted.")
    return got


def _int(low: int, high: int, default: int, text: str) -> dict:
    return {"type": "integer", "minimum": low, "maximum": high, "default": default, "description": text}


_SEVERITY = "Lowest severity to include, 0-10."
_TYPE = {"type": "string", "enum": IOC_TYPES, "description": "Kind of indicator."}


def _tool(fn, title: str, description: str, props: dict, required: tuple = (), writes: bool = False) -> dict:
    return {
        "fn": fn,
        "spec": {
            "name": fn.__name__, "title": title, "description": description,
            "inputSchema": {"type": "object", "properties": props, "required": list(required),
                            "additionalProperties": False},
            "annotations": {"title": title, "readOnlyHint": not writes, "destructiveHint": False,
                            "idempotentHint": not writes, "openWorldHint": True},
        },
    }


TOOLS = {t["spec"]["name"]: t for t in (
    _tool(lookup_ioc, "Look up a threat indicator",
          "Check whether one URL, domain, IP address, file hash, package or CVE id is on Nullcone's list of "
          "known threats. Matches the exact value only: write domains in lowercase, and for a URL check the "
          "full URL and then its domain. Sends the value to nullcone.ai as written, so do not look up "
          "private hosts.",
          {"value": {"type": "string", "maxLength": 2048,
                     "description": "One value, such as \"evil.example.com\", \"203.0.113.9\", a SHA-256, "
                                    "\"npm:package-name\" or \"CVE-2026-12345\"."}}, ("value",)),
    _tool(recent_threats, "List recent threats",
          "List the threats most recently seen by Nullcone, newest first.",
          {"limit": _int(1, 200, 20, "How many to return."), "min_severity": _int(0, 10, 5, _SEVERITY)}),
    _tool(search_by_type, "List threats of one type",
          "List recent threats of one type, such as malicious domains, prompt injection text (prompt) or "
          "malicious AI skills and packages (skill), newest first.",
          {"ioc_type": _TYPE, "limit": _int(1, 200, 20, "How many to return."),
           "min_severity": _int(0, 10, 0, _SEVERITY)}, ("ioc_type",)),
    _tool(get_stats, "Show database size",
          "Return how many threat signatures and malware families Nullcone lists right now.", {}),
    _tool(poll_since, "List threats added after an id",
          "List threats with an id above last_id, oldest first, for copying the list in steps. Pass the "
          "returned next_id as last_id next time.",
          {"last_id": _int(0, 2**63 - 1, 0, "Highest id already seen; 0 starts at the beginning."),
           "batch_size": _int(1, 500, 50, "How many to return."), "min_severity": _int(0, 10, 0, _SEVERITY)}),
    _tool(submit_ioc, "Report a threat publicly",
          "Report one malicious indicator to Nullcone's public list. Use only when the user asks to report "
          "it. Everything sent, including context, is visible to anyone: leave out private names, paths "
          "and logins. New reports are marked unverified until other sources confirm them.",
          {"ioc_type": _TYPE, "value": {"type": "string", "minLength": 1, "maxLength": 2048,
                                        "description": "The malicious value."},
           "severity": _int(0, 10, 5, "5 medium, 7 high, 9 critical."),
           "confidence": _int(0, 100, 70, "How sure the report is."),
           "context": {"type": "string", "maxLength": 4096, "default": "",
                       "description": "Why it is malicious. Public."},
           "tags": {"type": "string", "default": "", "description": "Comma-separated tags."},
           "family_hint": {"type": "string", "maxLength": 100, "default": "",
                           "description": "Malware family, if known."}},
          ("ioc_type", "value"), writes=True),
)}


def _checked(spec: dict, args) -> dict:
    """Arguments that fit the tool's schema, or a ToolError that says what to change."""
    if not isinstance(args, dict):
        raise ToolError("Arguments must be an object.")
    props = spec["inputSchema"]["properties"]
    unknown = sorted(set(args) - set(props))
    if unknown:
        raise ToolError(f"Unknown argument(s): {', '.join(unknown)}. Known: {', '.join(props) or 'none'}.")
    for name in spec["inputSchema"]["required"]:
        if name not in args:
            raise ToolError(f"Missing argument: {name}.")
    for name, val in args.items():
        rule = props[name]
        if rule["type"] == "integer":
            if isinstance(val, bool) or not isinstance(val, int):
                raise ToolError(f"{name} must be a whole number.")
            if not rule["minimum"] <= val <= rule["maximum"]:
                raise ToolError(f"{name} must be between {rule['minimum']} and {rule['maximum']}.")
        elif not isinstance(val, str):
            raise ToolError(f"{name} must be text.")
        elif "enum" in rule and val not in rule["enum"]:
            raise ToolError(f"{name} must be one of: {', '.join(rule['enum'])}.")
        elif len(val) > rule.get("maxLength", len(val)):
            raise ToolError(f"{name} is too long: the limit is {rule['maxLength']} characters.")
    return args


# --- MCP over stdio --------------------------------------------------------

def _call(params: dict) -> dict:
    tool = TOOLS[params["name"]]
    try:
        result, failed = tool["fn"](**_checked(tool["spec"], params.get("arguments") or {})), False
    except ToolError as e:
        result, failed = {"error": str(e)}, True
    return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}], "isError": failed}


def handle(msg) -> dict | None:
    """The reply to one JSON-RPC message, or None for a notification."""
    if not isinstance(msg, dict) or not isinstance(msg.get("method"), str):
        if isinstance(msg, dict) and ("result" in msg or "error" in msg):
            return None
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}
    if "id" not in msg:
        return None
    method, params = msg["method"], msg.get("params") or {}
    reply = {"jsonrpc": "2.0", "id": msg["id"]}
    if not isinstance(params, dict):
        reply["error"] = {"code": -32602, "message": "params must be an object"}
    elif method == "initialize":
        asked = params.get("protocolVersion")
        reply["result"] = {
            "protocolVersion": asked if asked in _PROTOCOLS else _PROTOCOLS[0],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "nullcone", "title": "Nullcone", "version": VERSION},
            "instructions": INSTRUCTIONS,
        }
    elif method == "ping":
        reply["result"] = {}
    elif method == "tools/list":
        reply["result"] = {"tools": [t["spec"] for t in TOOLS.values()]}
    elif method == "tools/call":
        if params.get("name") not in TOOLS:
            reply["error"] = {"code": -32602, "message": f"Unknown tool: {params.get('name')}"}
        else:
            reply["result"] = _call(params)
    else:
        reply["error"] = {"code": -32601, "message": f"Method not found: {method}"}
    return reply


def main() -> None:
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            try:
                reply = handle(msg)
            except Exception as e:      # one bad answer must not end the session's tools
                print(f"nullcone mcp: {type(e).__name__}: {e}", file=sys.stderr)
                reply = {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None,
                         "error": {"code": -32603, "message": "Internal error in the Nullcone plugin"}}
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
