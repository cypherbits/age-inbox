#!/usr/bin/env python3
"""Validate docs/openapi.yaml and compare its paths with the Axum router."""
from __future__ import annotations

import re
import sys
from pathlib import Path

from openapi_spec_validator import validate
from openapi_spec_validator.readers import read_from_filename

ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "docs" / "openapi.yaml"
ROUTER_PATH = ROOT / "crates" / "age-inbox-server" / "src" / "api" / "mod.rs"


def main() -> int:
    spec, _ = read_from_filename(SPEC_PATH)
    validate(spec)
    documented_paths = set(spec["paths"])
    routes = re.findall(r'\.route\(\s*"([^"]+)"', ROUTER_PATH.read_text(encoding="utf-8"))
    router_paths = {route.replace("{*path}", "{path}") for route in routes}
    if router_paths != documented_paths:
        print("OpenAPI paths and router paths differ:")
        print("  only in router:", sorted(router_paths - documented_paths))
        print("  only in OpenAPI:", sorted(documented_paths - router_paths))
        return 1
    operation_ids = [
        operation["operationId"]
        for path_item in spec["paths"].values()
        for method, operation in path_item.items()
        if method in {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
    ]
    if len(operation_ids) != len(set(operation_ids)):
        print("OpenAPI operationId values are not unique")
        return 1
    print(f"OpenAPI {spec['openapi']} valid: {len(documented_paths)} paths, {len(operation_ids)} operations")
    return 0


if __name__ == "__main__":
    sys.exit(main())
