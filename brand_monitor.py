#!/usr/bin/env python3
"""Zero-dependency OSINT utility for checking candidate brand domains via DNS and CT logs."""

import argparse
import json
import socket
import sys
import urllib.parse
import urllib.request


def load_candidates(cli_candidates: list[str] | None, file_path: str | None) -> list[str]:
    candidates: list[str] = []
    if cli_candidates:
        candidates.extend(cli_candidates)
    if file_path:
        with open(file_path, "r", encoding="utf-8") as handle:
            for line in handle:
                cleaned = line.strip()
                if cleaned and not cleaned.startswith("#"):
                    candidates.append(cleaned)
    seen: set[str] = set()
    ordered: list[str] = []
    for item in candidates:
        normalized = item.lower().rstrip(".")
        if normalized and normalized not in seen:
            seen.add(normalized)
            ordered.append(normalized)
    return ordered


def resolve_dns(domain: str, timeout: float) -> list[str]:
    addresses: list[str] = []
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        info = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for entry in info:
            addr = entry[4][0]
            if addr not in addresses:
                addresses.append(addr)
    except socket.gaierror:
        return []
    finally:
        socket.setdefaulttimeout(old_timeout)
    return addresses


def query_crt_sh(domain: str, timeout: float) -> list[str]:
    encoded = urllib.parse.quote(f"%.{domain}")
    url = f"https://crt.sh/?q={encoded}&output=json"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "brand-monitor/1.0 (+passive-osint)"},
    )
    names: set[str] = set()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(payload, list):
                for row in payload:
                    name_val = str(row.get("name_value", ""))
                    for entry in name_val.splitlines():
                        clean = entry.strip().lstrip("*.")
                        if clean:
                            names.add(clean)
    except Exception:
        return []
    return sorted(names)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Passive DNS and Certificate Transparency checker for brand impersonation candidates."
    )
    parser.add_argument(
        "-d",
        "--domain",
        required=True,
        help="Protected primary brand domain (e.g., example.com)",
    )
    parser.add_argument(
        "-c",
        "--candidates",
        nargs="+",
        help="One or more candidate domains to inspect",
    )
    parser.add_argument(
        "-f",
        "--file",
        help="Path to a text file containing candidate domains (one per line)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Network timeout in seconds for DNS and CT lookups (default: 15.0)",
    )
    parser.add_argument(
        "--skip-ct",
        action="store_true",
        help="Skip Certificate Transparency lookups and only perform DNS checks",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    candidates = load_candidates(args.candidates, args.file)
    if not candidates:
        print("No candidate domains provided. Use -c or -f.", file=sys.stderr)
        return 1

    print(f"Protected brand domain: {args.domain.lower().rstrip('.')}")
    print(f"Checking {len(candidates)} candidate domain(s) (timeout={args.timeout}s)...\n")

    for candidate in candidates:
        ips = resolve_dns(candidate, args.timeout)
        status = ", ".join(ips) if ips else "NXDOMAIN / No A or AAAA record"
        print(f"[DNS] {candidate} -> {status}")

        if not args.skip_ct:
            ct_names = query_crt_sh(candidate, args.timeout)
            if ct_names:
                preview = ", ".join(ct_names[:8])
                extra = f" (+{len(ct_names) - 8} more)" if len(ct_names) > 8 else ""
                print(f"      CT SANs: {preview}{extra}")
            else:
                print("      CT SANs: None found or lookup timed out")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
