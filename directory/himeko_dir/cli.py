"""CLI entrypoint for running the Himeko directory server."""

from __future__ import annotations

import argparse
from typing import Sequence

import uvicorn

from .crypto import normalize_origin
from .server import DirectoryConfig, create_app


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="himeko_dir",
        description="Run the Himeko v0.1 directory and ICE signaling server.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    parser.add_argument(
        "--origin",
        default=None,
        help="Canonical directory origin URL (default: derived from scheme, host, and port)",
    )
    parser.add_argument(
        "--db",
        default="himeko_dir.db",
        help="SQLite database path (default: himeko_dir.db)",
    )
    parser.add_argument("--tls-cert", default=None, help="Path to TLS certificate PEM file")
    parser.add_argument("--tls-key", default=None, help="Path to TLS private key PEM file")
    parser.add_argument(
        "--disable-listing",
        action="store_true",
        help="Disable GET /users directory listing",
    )
    return parser


def parse_args_to_config(argv: Sequence[str] | None = None) -> tuple[argparse.Namespace, DirectoryConfig]:
    parser = build_parser()
    args = parser.parse_args(argv)

    if bool(args.tls_cert) != bool(args.tls_key):
        parser.error("--tls-cert and --tls-key must be provided together")

    scheme = "https" if args.tls_cert else "http"
    host_part = f"[{args.host}]" if ":" in args.host and not args.host.startswith("[") else args.host
    raw_origin = args.origin if args.origin is not None else f"{scheme}://{host_part}:{args.port}"
    origin = normalize_origin(raw_origin)

    config = DirectoryConfig(
        origin=origin,
        db_path=args.db,
        enable_listing=not args.disable_listing,
    )
    return args, config


def main(argv: Sequence[str] | None = None) -> None:
    args, config = parse_args_to_config(argv)
    app = create_app(config)
    uvicorn_kwargs: dict[str, object] = {
        "host": args.host,
        "port": args.port,
    }
    if args.tls_cert and args.tls_key:
        uvicorn_kwargs["ssl_certfile"] = args.tls_cert
        uvicorn_kwargs["ssl_keyfile"] = args.tls_key
    uvicorn.run(app, **uvicorn_kwargs)
