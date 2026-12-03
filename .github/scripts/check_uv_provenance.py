#!/usr/bin/env python3
"""Collect the exact installed uv binary's upstream image binding for CI verification."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.http import HttpError
from core.oci.client import RegistryError
from core.security.log_sanitisation import sanitise_for_terminal
from packages.sca.sbom_inventory.uv_provenance import prepare, retain_publisher_bundle


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-dir", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--binding-only", action="store_true",
                      help="Retain the binary binding; defer publisher bundle acquisition")
    mode.add_argument("--publisher-response", type=Path,
                      help="Validate and retain a host-fetched publisher API response")
    args = parser.parse_args(argv)
    try:
        if args.publisher_response is not None:
            retain_publisher_bundle(args.out, args.publisher_response)
        else:
            prepare(args.audit_dir, args.out, binding_only=args.binding_only)
    except (OSError, ValueError, TypeError, KeyError, HttpError, RegistryError) as error:
        parser.exit(1, "uv provenance unavailable: " + sanitise_for_terminal(str(error)) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
