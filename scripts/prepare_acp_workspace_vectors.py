#!/usr/bin/env python3
"""Translate pinned ACP legacy vector field names, never regenerate expected hashes."""
import json
import sys
from pathlib import Path


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key: {key}")
        result[key] = value
    return result


def convert(fixture):
    if (fixture["contract_version"] != "v0.1"
            or fixture["algorithm"] != "SHA-256"
            or fixture["canonicalization"] != "RFC 8785 JCS"
            or fixture["domain_separator"] != "engageguard/action-hash/v1\x00"
            or fixture["digest_encoding"] != "64 lowercase hexadecimal characters"):
        raise ValueError("unexpected ACP workspace contract metadata")
    vectors = fixture["vectors"]
    if len(vectors) != 2 or len({v["name"] for v in vectors}) != 2:
        raise ValueError("expected two distinct pinned ACP vectors")
    return {
        "schema_version": "workspace-actionhash-fixtures.v0.1",
        "domain_separator": r"engageguard/action-hash/v1\u0000",
        "vectors": [
            {"name": v["name"], "action": v["action"],
             "canonical": v["canonical_json"], "sha256": v["action_hash"]}
            for v in vectors
        ],
    }


if __name__ == "__main__":
    source, destination = map(Path, sys.argv[1:])
    data = json.loads(source.read_text(encoding="utf-8"), object_pairs_hook=unique)
    destination.write_text(json.dumps(convert(data), ensure_ascii=False) + "\n", encoding="utf-8")
