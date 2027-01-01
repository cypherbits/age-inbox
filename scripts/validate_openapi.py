#!/usr/bin/env python3
"""Validate docs/openapi.yaml and compare its paths/methods with the Axum router."""
from __future__ import annotations

import re
import sys
from pathlib import Path

from openapi_spec_validator import validate
from openapi_spec_validator.readers import read_from_filename

ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "docs" / "openapi.yaml"
ROUTER_PATH = ROOT / "crates" / "age-inbox-server" / "src" / "api" / "mod.rs"
METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def main() -> int:
    spec, _ = read_from_filename(SPEC_PATH)
    validate(spec)
    source = ROUTER_PATH.read_text(encoding="utf-8")
    v1_block = source.split("let v1 = Router::new()", 1)[1].split("let v2 = Router::new()", 1)[0]
    v2_block = source.split("let v2 = Router::new()", 1)[1].split(".fallback(v2_not_found)", 1)[0]
    route_pattern = re.compile(
        r'\.route\(\s*"([^"]+)"\s*,\s*(?:axum::routing::)?(get|post|delete)\(', re.S
    )
    router_pairs = {
        (prefix + path.replace("{*path}", "{path}"), method.lower())
        for prefix, block in (("", v1_block), ("/v2", v2_block))
        for path, method in route_pattern.findall(block)
    }
    documented_pairs = {
        (path, method)
        for path, path_item in spec["paths"].items()
        for method in path_item
        if method in METHODS
    }
    if router_pairs != documented_pairs:
        print("OpenAPI paths/methods and router routes differ:")
        print("  only in router:", sorted(router_pairs - documented_pairs))
        print("  only in OpenAPI:", sorted(documented_pairs - router_pairs))
        return 1
    operation_ids = [
        operation["operationId"]
        for path_item in spec["paths"].values()
        for method, operation in path_item.items()
        if method in METHODS
    ]
    if len(operation_ids) != len(set(operation_ids)):
        print("OpenAPI operationId values are not unique")
        return 1
    print(
        f"OpenAPI {spec['openapi']} valid: {len(spec['paths'])} paths, "
        f"{len(operation_ids)} operations"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
