#!/usr/bin/env python3
"""
BGP network policy visualizer — replicates the bgp.tools "network policies" view.

Algorithm (mirrors bgp.tools):
  1. Gather all AS paths for every prefix originated by the target ASN.
  2. Truncate each path at the outermost (collector-side) Tier 1 ASN found.
  3. Group prefixes whose truncated path-sets are identical — each group is a policy.
  4. Render one Graphviz diagram per policy.

Usage:
    python3 bgp_topology.py [ASN] [options]

Options:
    --output DIR    Directory for output files (default: ./output)
    --format        svg | png | pdf  (default: svg)
    --no-names      Skip AS name lookups (faster)
    --no-cache      Ignore cached API responses

Dependencies: python3-requests, python3-graphviz, graphviz (apt)
"""

import argparse
import hashlib
import json
import re
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import requests
import graphviz

# ── Tier 1 ASNs & names ───────────────────────────────────────────────────────
_TIER1_NAMES_FILE = Path(__file__).parent / "tier1_names.json"
TIER1_NAMES: dict[int, str] = {
    int(k): v for k, v in json.loads(_TIER1_NAMES_FILE.read_text()).items()
}
TIER1 = set(TIER1_NAMES.keys())

# ── API / cache setup ─────────────────────────────────────────────────────────
RIPE_STAT        = "https://stat.ripe.net/data"
BGP_STATE_TIMEOUT = 120
CACHE_DIR        = Path(".bgp_cache")

SESSION = requests.Session()
SESSION.headers["User-Agent"] = "bgp-topology-visualizer/1.0 (contact: your@email.com)"

USE_CACHE = True   # toggled by --no-cache


def _cache_path(key: str) -> Path:
    CACHE_DIR.mkdir(exist_ok=True)
    return CACHE_DIR / (hashlib.md5(key.encode()).hexdigest() + ".json")


def cache_get(key: str):
    if not USE_CACHE:
        return None
    p = _cache_path(key)
    return json.loads(p.read_text()) if p.exists() else None


def cache_set(key: str, value):
    _cache_path(key).write_text(json.dumps(value))


# ── RIPE stat helpers ─────────────────────────────────────────────────────────

def ripe(endpoint: str, timeout: int = 60, **params) -> dict:
    url = f"{RIPE_STAT}/{endpoint}/data.json"
    r = SESSION.get(url, params=params, timeout=timeout)
    r.raise_for_status()
    return r.json()["data"]


def get_announced_prefixes(asn: int) -> list[str]:
    key = f"prefixes-{asn}"
    if (c := cache_get(key)) is not None:
        print(f"  (cache) {len(c)} prefix(es)")
        return c
    data  = ripe("announced-prefixes", resource=f"AS{asn}")
    result = [p["prefix"] for p in data.get("prefixes", [])]
    cache_set(key, result)
    print(f"  {len(result)} prefix(es)")
    return result


def get_raw_paths(prefix: str) -> list[list[int]]:
    """Return all AS paths for a prefix (ASNs as ints, origin last)."""
    key = f"bgp-state-{prefix}"
    if (c := cache_get(key)) is not None:
        return c
    data  = ripe("bgp-state", timeout=BGP_STATE_TIMEOUT, resource=prefix)
    paths = []
    for entry in data.get("bgp_state", []):
        raw = entry.get("path", [])
        flat = []
        for hop in raw:
            if isinstance(hop, list):
                flat.extend(int(x) for x in hop if str(x).isdigit())
            elif str(hop).isdigit():
                flat.append(int(hop))
        if flat:
            paths.append(flat)
    cache_set(key, paths)
    return paths


def get_upstream_asns(asn: int) -> set[int]:
    """Return the set of ASNs that are confirmed upstreams (type='left') of asn."""
    key = f"neighbours-{asn}"
    if (c := cache_get(key)) is not None:
        return set(c)
    data = ripe("asn-neighbours", resource=f"AS{asn}")
    upstreams = [n["asn"] for n in data.get("neighbours", []) if n["type"] == "left"]
    cache_set(key, upstreams)
    return set(upstreams)


def _clean_asname(raw: str) -> str:
    """
    Trim noisy suffixes from an as-name / RDAP name field to produce a
    short, bgp.tools-style label.
    Examples:
      COGENT-174      → COGENT
      GTT-BACKBONE    → GTT
      ATT-INTERNET4   → ATT
      NTT-DATA-2914   → NTT-DATA
      ZAYO-6461       → ZAYO
      COLOCLUE-AS     → COLOCLUE
      LOWPING-NL      → LOWPING-NL   (country code kept — it's meaningful)
    """
    # Strip trailing -<digits> or -AS or -<known-words>
    noise = r'-(?:\d+|AS|BACKBONE|INTERNET\d*|TRANSIT|NETWORK|GLOBAL|DATA2|APAC[\w]*)$'
    cleaned = re.sub(noise, '', raw, flags=re.IGNORECASE).strip()
    return cleaned or raw


def _ripe_asname(asn: int) -> str:
    url = f"https://rest.db.ripe.net/ripe/aut-num/AS{asn}.json"
    r = SESSION.get(url, timeout=15)
    if not r.ok:
        return ""
    attrs = r.json()["objects"]["object"][0]["attributes"]["attribute"]
    as_name = next((a["value"] for a in attrs if a["name"] == "as-name"), "")
    descr   = next((a["value"] for a in attrs if a["name"] == "descr"), "")
    # Prefer descr's first word when as-name looks like an old opaque code
    # (e.g. TWELVE99 → descr "Arelion, f/k/a …" → "Arelion")
    if as_name and descr:
        first_descr_word = descr.split()[0].rstrip(",;")
        # Use descr when as-name is an opaque code containing digits (e.g. TWELVE99)
        # but not when it's a clean alphabetic acronym like DTAG or COGENT
        if re.search(r'\d', as_name) and re.search(r'[a-z]', first_descr_word):
            return first_descr_word
    return _clean_asname(as_name) if as_name else ""


def _arin_asname(asn: int) -> str:
    url = f"https://rdap.arin.net/registry/autnum/{asn}"
    r = SESSION.get(url, timeout=15)
    if not r.ok:
        return ""
    name = r.json().get("name", "")
    return _clean_asname(name)


def _apnic_asname(asn: int) -> str:
    url = f"https://rdap.apnic.net/autnum/{asn}"
    r = SESSION.get(url, timeout=15)
    if not r.ok:
        return ""
    name = r.json().get("name", "")
    return _clean_asname(name)


def get_asn_name(asn: int) -> str:
    if asn in TIER1_NAMES:
        return TIER1_NAMES[asn]
    key = f"asname2-{asn}"
    if (c := cache_get(key)) is not None:
        return c
    name = ""
    for fetcher in (_ripe_asname, _arin_asname, _apnic_asname):
        try:
            name = fetcher(asn)
            if name:
                break
        except Exception:
            continue
    cache_set(key, name)
    return name


# ── Path processing ───────────────────────────────────────────────────────────

def dedupe_prepend(path: list[int]) -> list[int]:
    """Remove consecutive duplicate ASNs (AS-path prepending)."""
    out = []
    for a in path:
        if not out or out[-1] != a:
            out.append(a)
    return out


def truncate_at_tier1(path: list[int]) -> list[int] | None:
    """
    Paths arrive as [collector_peer, ..., direct_upstream, origin].
    Scan left-to-right; keep from the first Tier 1 found onward (toward origin).
    Returns None if no Tier 1 is present in the path.
    """
    for i, asn in enumerate(path):
        if asn in TIER1:
            return path[i:]   # [tier1, ..., origin]
    return None


def process_prefix(origin: int, prefix: str, upstreams: set[int]) -> set[tuple[int, ...]]:
    """
    Return the set of unique truncated paths for this prefix.
    Each path runs from the outermost Tier 1 down to origin, preserving all
    intermediate hops. Only paths whose direct hop into origin is a confirmed
    upstream (not a peer) are kept.
    """
    raw_paths = get_raw_paths(prefix)
    truncated: set[tuple[int, ...]] = set()
    for raw in raw_paths:
        path = dedupe_prepend(raw)
        if len(path) < 2 or path[-1] != origin:
            continue
        if path[-2] not in upstreams:
            continue
        t = truncate_at_tier1(path)
        if t is not None:
            truncated.add(tuple(t))
    return truncated


# ── Policy grouping ───────────────────────────────────────────────────────────

def build_policies(
    origin: int,
    prefixes: list[str],
) -> dict[frozenset, list[str]]:
    """
    Returns {frozenset_of_truncated_paths: [prefix, ...]}
    Each frozenset is a unique policy (same truncated-path fingerprint).
    """
    prefix_paths: dict[str, frozenset] = {}

    print("\n[2/4] Fetching confirmed upstreams…")
    upstreams = get_upstream_asns(origin)
    print(f"       {len(upstreams)} confirmed upstream(s) for AS{origin}")

    print("\n[3/4] Fetching & truncating AS paths…")
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(process_prefix, origin, p, upstreams): p for p in prefixes}
        for fut in as_completed(futures):
            prefix = futures[fut]
            try:
                paths = fut.result()
                prefix_paths[prefix] = frozenset(paths)
                print(f"       {prefix}: {len(paths)} unique truncated path(s)")
            except Exception as e:
                print(f"       {prefix}: ERROR — {e}")
                prefix_paths[prefix] = frozenset()

    # Group prefixes by identical path-fingerprint
    policies: dict[frozenset, list[str]] = defaultdict(list)
    for prefix, fp in prefix_paths.items():
        if fp:
            policies[fp].append(prefix)

    return dict(policies)


# ── Graphviz rendering ────────────────────────────────────────────────────────

TIER1_COLOUR    = "#E74C3C"   # red   — Tier 1 at the top
TRANSIT_COLOUR  = "#F39C12"   # amber — intermediate transit
UPSTREAM_COLOUR = "#F39C12"   # same as transit (direct upstreams)
ORIGIN_COLOUR   = "#3498DB"   # blue  — your ASN
FONT            = "Helvetica"


def make_label(asn: int, names: dict[int, str]) -> str:
    name = names.get(asn, "")
    if name:
        short = name[:28] + ("…" if len(name) > 28 else "")
        return f"AS{asn}\n{short}"
    return f"AS{asn}"


def render_combined(
    origin: int,
    policies: dict[frozenset, list[str]],
    names: dict[int, str],
    out_dir: Path,
    fmt: str,
):
    """Render all policies merged into one diagram."""

    nodes: set[int] = set()
    edges: dict[tuple[int, int], int] = defaultdict(int)

    for fp in policies:
        for path in fp:
            nodes.update(path)
            for i in range(len(path) - 1):
                edges[(path[i], path[i + 1])] += 1

    all_prefixes = sorted(p for pfx_list in policies.values() for p in pfx_list)

    dot = graphviz.Digraph(
        name="bgp_topology",
        format=fmt,
        graph_attr={
            "rankdir":    "LR",
            "splines":    "ortho",
            "nodesep":    "0.3",
            "ranksep":    "0.9",
            "concentrate":"true",
        },
        node_attr={
            "style":    "filled,rounded",
            "shape":    "box",
            "fontname": FONT,
            "fontsize": "10",
            "margin":   "0.08,0.04",
            "height":   "0.3",
            "penwidth": "0",
        },
        edge_attr={
            "color":     "#888888",
            "arrowsize": "0.6",
        },
    )

    # Pin origin on the left, Tier 1s on the right
    with dot.subgraph() as s:
        s.attr(rank="source")
        s.node(str(origin))
    with dot.subgraph() as s:
        s.attr(rank="sink")
        for n in nodes:
            if n in TIER1:
                s.node(str(n))

    # Nodes
    for asn in nodes:
        if asn == origin:
            colour, fc = ORIGIN_COLOUR, "white"
        elif asn in TIER1:
            colour, fc = TIER1_COLOUR, "white"
        else:
            colour, fc = TRANSIT_COLOUR, "#1a1a2e"
        dot.node(
            str(asn),
            label    = make_label(asn, names),
            fillcolor= colour,
            fontcolor= fc,
        )

    # Edges — reversed so arrows point from origin toward Tier 1
    for (a, b) in edges:
        dot.edge(str(b), str(a))

    out_path = out_dir / f"AS{origin}_topology"
    dot.render(str(out_path), cleanup=True)
    print(f"  {out_path}.{fmt}  ({len(all_prefixes)} prefix(es), "
          f"{len(nodes)} nodes, {len(edges)} edges)")


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    global USE_CACHE

    parser = argparse.ArgumentParser(description="BGP network policy visualizer")
    parser.add_argument("asn",      nargs="?", type=int, default=215296)
    parser.add_argument("--output", "-o", default="output",
                        help="Output directory, absolute or relative (default: ./output)")
    parser.add_argument("--format", "-f", default="svg",
                        choices=["svg", "png", "pdf"])
    parser.add_argument("--no-names",  action="store_true",
                        help="Skip AS name lookups")
    parser.add_argument("--no-cache",  action="store_true",
                        help="Ignore cached API responses")
    args = parser.parse_args()

    if args.no_cache:
        USE_CACHE = False

    asn     = args.asn
    out_dir = Path(args.output).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"\n=== BGP Network Policies for AS{asn} ===\n")

    # 1. Prefixes
    print("[1/5] Announced prefixes…")
    prefixes = get_announced_prefixes(asn)
    if not prefixes:
        print("No prefixes found.")
        sys.exit(1)
    for p in prefixes:
        print(f"       {p}")

    # 2. Paths → policies
    policies = build_policies(asn, prefixes)
    print(f"\n  → {len(policies)} policy group(s) found")

    if not policies:
        print("No usable paths (no Tier 1 ASN seen in any path).")
        sys.exit(1)

    # 3. Collect all ASNs across all policies
    all_asns: set[int] = {asn}
    for fp in policies:
        for path in fp:
            all_asns.update(path)

    # 4. AS names
    names: dict[int, str] = {}
    if not args.no_names:
        print(f"\n[4/5] Resolving {len(all_asns)} AS names…")
        for n in sorted(all_asns):
            name = get_asn_name(n)
            if name:
                names[n] = name[:28] + ("…" if len(name) > 28 else "")
            time.sleep(0.15)
    else:
        print("\n[4/5] Skipping AS name resolution")

    # 5. Render
    print(f"\n[5/5] Rendering combined diagram ({len(policies)} policies merged) → {out_dir}/")
    render_combined(asn, policies, names, out_dir, args.format)


if __name__ == "__main__":
    main()
