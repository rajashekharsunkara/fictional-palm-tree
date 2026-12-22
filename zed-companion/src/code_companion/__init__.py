import argparse
import sys
from pathlib import Path

from code_companion.config import set_workspace_root, get_workspace_root
from code_companion.server import mcp, logger


def main() -> None:
    """CLI entrypoint for Code Companion MCP server."""
    parser = argparse.ArgumentParser(
        description="High-efficiency, fault-detecting MCP code companion server for any workspace."
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "http", "sse"],
        default="stdio",
        help="MCP transport protocol (stdio or http)."
    )
    parser.add_argument(
        "--root",
        type=str,
        default=None,
        help="Workspace root path (overrides WORKSPACE_ROOT environment variable)."
    )
    parser.add_argument(
        "--host",
        type=str,
        default="0.0.0.0",
        help="Host address for HTTP transport (default: 0.0.0.0)."
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port for HTTP transport (default: 8080)."
    )

    args = parser.parse_args()

    if args.root:
        set_workspace_root(args.root)

    root = get_workspace_root()
    logger.info(f"Starting Code Companion MCP server for workspace: {root}")
    logger.info(f"Transport mode: {args.transport}")

    if args.transport == "http":
        mcp.run(
            transport="http",
            host=args.host,
            port=args.port,
            stateless_http=True
        )
    elif args.transport == "sse":
        mcp.run(
            transport="sse",
            host=args.host,
            port=args.port
        )
    else:
        # Default: stdio
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
