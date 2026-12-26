"""Load and validate optional YAML service inventory metadata with closed allowlists."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path

import duckdb
import yaml

from pqcmap_cbom.db import transaction
from pqcmap_cbom.fs import read_bounded_regular_file

ALLOWED_EXPOSURE = {"internet", "dmz", "internal", "airgap"}
ALLOWED_SYSTEM_TYPE = {"nss", "hva", "fce", "standard"}
ALLOWED_CRITICALITY = {"critical", "high", "medium", "low"}
ALLOWED_TOP_KEYS = {"services"}
ALLOWED_SERVICE_KEYS = {
    "name",
    "endpoint_pattern",
    "host_pattern",
    "owner",
    "image_ref",
    "repo_path",
    "exposure",
    "system_type",
    "data_retention_years",
    "migration_years",
    "criticality",
    "notes",
}
MAX_INVENTORY_BYTES = 2 * 1024 * 1024
MAX_YAML_NODES = 10_000
_MISSING = object()


class _NoAliasSafeLoader(yaml.SafeLoader):
    """SafeLoader rejecting YAML anchors/aliases and enforcing node count cap."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._node_count = 0

    def compose_node(self, parent, index):
        self._node_count += 1
        if self._node_count > MAX_YAML_NODES:
            raise yaml.YAMLError(f"YAML exceeds maximum node count ({MAX_YAML_NODES})")
        return super().compose_node(parent, index)

    def compose_anchor(self, *args, **kwargs):
        raise yaml.YAMLError("YAML anchors/aliases are forbidden in service inventory")

    def construct_alias(self, *args, **kwargs):
        raise yaml.YAMLError("YAML anchors/aliases are forbidden in service inventory")

    def construct_mapping(self, node, deep: bool = False):
        if not isinstance(node, yaml.MappingNode):
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"expected a mapping node, but found {node.id}",
                node.start_mark,
            )
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.YAMLError("YAML merge keys are forbidden in service inventory")
        self.flatten_mapping(node)
        mapping: dict = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=True)
            try:
                is_dup = key in mapping
            except TypeError as exc:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "found unhashable key",
                    key_node.start_mark,
                ) from exc
            if is_dup:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"duplicate mapping key {key!r}",
                    key_node.start_mark,
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


_IPV6_BRACKET_RE = re.compile(r"\[([0-9a-fA-F:.?*]+(?:%[0-9a-zA-Z_.*?+-]+)?)\]")
_CHAR_CLASS_RE = re.compile(r"\[!?.+?\]")


def _prepare_fnmatch_and_specificity(pat: str, kind: str) -> tuple[str, int, int, int]:
    """Return (fnmatch_pattern, exact_rank, wildcard_count, literal_char_count)."""

    def _esc_v6(m: re.Match[str]) -> str:
        inner = m.group(1)
        return f"[[]{inner}[]]" if ":" in inner else m.group(0)

    def _norm_v6(m: re.Match[str]) -> str:
        inner = m.group(1)
        return f"({inner})" if ":" in inner else m.group(0)

    fn_pat = _IPV6_BRACKET_RE.sub(_esc_v6, pat)
    spec_pat = _IPV6_BRACKET_RE.sub(_norm_v6, pat)
    char_classes = _CHAR_CLASS_RE.findall(spec_pat)
    stripped_classes = _CHAR_CLASS_RE.sub("", spec_pat)
    wc = stripped_classes.count("*") + stripped_classes.count("?") + len(char_classes)
    lit_len = len(stripped_classes) - stripped_classes.count("*") - stripped_classes.count("?")
    exact_rank = (2 if kind == "endpoint" else 1) if wc == 0 else 0
    return fn_pat, exact_rank, wc, lit_len


def match_service(
    endpoint_key: str,
    host: str,
    sni: str | None,
    services: list[dict],
) -> dict | None:
    """Match a wire endpoint against service_inventory by specificity then priority_order."""
    ep_l = endpoint_key.strip().lower()
    candidates: list[str] = []
    for h in (host, sni):
        if h and h.strip():
            c = h.strip().lower().rstrip(".")
            if c:
                candidates.append(c)
                if c.startswith("[") and c.endswith("]") and len(c) > 2:
                    candidates.append(c[1:-1])
                elif ":" in c:
                    candidates.append(f"[{c}]")

    best_key: tuple[int, int, int, int, int, int] | None = None
    best_svc: dict | None = None

    for list_idx, svc in enumerate(services):
        raw_prio = svc.get("priority_order")
        prio = (
            raw_prio if isinstance(raw_prio, int) and not isinstance(raw_prio, bool) else list_idx
        )

        ep = svc.get("endpoint_pattern")
        if isinstance(ep, str) and ep.strip():
            ep_pat = ep.strip().lower()
            fn_pat, exact_rank, wc, lit_len = _prepare_fnmatch_and_specificity(ep_pat, "endpoint")
            if (wc == 0 and ep_l == ep_pat) or fnmatch.fnmatchcase(ep_l, fn_pat):
                cand_key = (-exact_rank, wc, -lit_len, prio, 0, list_idx)
                if best_key is None or cand_key < best_key:
                    best_key = cand_key
                    best_svc = svc

        hp = svc.get("host_pattern")
        if isinstance(hp, str) and hp.strip() and candidates:
            hp_pat = hp.strip().lower().rstrip(".")
            fn_pat, exact_rank, wc, lit_len = _prepare_fnmatch_and_specificity(hp_pat, "host")
            if any(
                (wc == 0 and cand == hp_pat) or fnmatch.fnmatchcase(cand, fn_pat)
                for cand in candidates
            ):
                cand_key = (-exact_rank, wc, -lit_len, prio, 1, list_idx)
                if best_key is None or cand_key < best_key:
                    best_key = cand_key
                    best_svc = svc

    return best_svc


def _strict_int(val: object, field: str, svc_name: str, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(
            f"service {svc_name!r}: {field} must be an integer, got {type(val).__name__}"
        )
    if not (lo <= val <= hi):
        raise ValueError(f"service {svc_name!r}: {field} must be in {lo}..{hi}")
    return val


def _strict_opt_str(val: object, field: str, svc_name: str) -> str | None:
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(
            f"service {svc_name!r}: {field} must be a string, got {type(val).__name__}"
        )
    return val.strip() or None


def load_inventory_file(con: duckdb.DuckDBPyConnection, path: str | Path) -> int:
    """Validate YAML service inventory against closed allowlists and upsert into DuckDB."""
    raw = read_bounded_regular_file(path, MAX_INVENTORY_BYTES, "inventory")

    loader = _NoAliasSafeLoader(raw.decode("utf-8"))
    try:
        data = loader.get_single_data()
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid inventory YAML: {exc}") from exc
    finally:
        loader.dispose()

    if not isinstance(data, dict):
        raise ValueError("inventory YAML must be a mapping containing a 'services' list")
    extra_top = set(data) - ALLOWED_TOP_KEYS
    if extra_top:
        raise ValueError(f"unknown top-level inventory keys: {sorted(map(str, extra_top))}")
    services = data.get("services")
    if not isinstance(services, list):
        raise ValueError("inventory YAML must contain a 'services' list")

    rows: list[tuple] = []
    seen_names: set[str] = set()
    for idx, svc in enumerate(services):
        if not isinstance(svc, dict):
            raise ValueError(f"services[{idx}] must be a mapping")
        extra = set(svc) - ALLOWED_SERVICE_KEYS
        if extra:
            raise ValueError(f"services[{idx}]: unknown keys {sorted(map(str, extra))}")

        raw_name = svc.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ValueError(f"services[{idx}].name is required non-empty string")
        name = raw_name.strip()
        if name in seen_names:
            raise ValueError(f"duplicate service name in inventory YAML: {name!r}")
        seen_names.add(name)

        exposure_raw = svc.get("exposure", _MISSING)
        if exposure_raw is _MISSING:
            exposure_raw = "internal"
        if not isinstance(exposure_raw, str):
            raise ValueError(f"service {name!r}: exposure must be a string")
        exposure = exposure_raw.strip().lower()
        if exposure not in ALLOWED_EXPOSURE:
            raise ValueError(
                f"service {name!r}: invalid exposure {exposure!r} "
                f"(allowed: {sorted(ALLOWED_EXPOSURE)})"
            )

        sys_raw = svc.get("system_type", _MISSING)
        if sys_raw is _MISSING:
            sys_raw = "standard"
        if not isinstance(sys_raw, str):
            raise ValueError(f"service {name!r}: system_type must be a string")
        sys_type = sys_raw.strip().lower()
        if sys_type not in ALLOWED_SYSTEM_TYPE:
            raise ValueError(
                f"service {name!r}: invalid system_type {sys_type!r} "
                f"(allowed: {sorted(ALLOWED_SYSTEM_TYPE)})"
            )

        crit_raw = svc.get("criticality", _MISSING)
        if crit_raw is _MISSING:
            crit_raw = "medium"
        if not isinstance(crit_raw, str):
            raise ValueError(f"service {name!r}: criticality must be a string")
        crit = crit_raw.strip().lower()
        if crit not in ALLOWED_CRITICALITY:
            raise ValueError(
                f"service {name!r}: invalid criticality {crit!r} "
                f"(allowed: {sorted(ALLOWED_CRITICALITY)})"
            )

        ret_raw = svc.get("data_retention_years", _MISSING)
        retention = _strict_int(
            5 if ret_raw is _MISSING else ret_raw,
            "data_retention_years",
            name,
            0,
            100,
        )
        mig_raw = svc.get("migration_years", _MISSING)
        migration = _strict_int(
            2 if mig_raw is _MISSING else mig_raw,
            "migration_years",
            name,
            0,
            30,
        )

        rows.append(
            (
                name,
                _strict_opt_str(svc.get("endpoint_pattern"), "endpoint_pattern", name),
                _strict_opt_str(svc.get("host_pattern"), "host_pattern", name),
                _strict_opt_str(svc.get("owner"), "owner", name),
                _strict_opt_str(svc.get("image_ref"), "image_ref", name),
                _strict_opt_str(svc.get("repo_path"), "repo_path", name),
                exposure,
                sys_type,
                retention,
                migration,
                crit,
                _strict_opt_str(svc.get("notes"), "notes", name),
                idx,
            )
        )

    with transaction(con):
        # Invalidate pre-inventory scores and correlations so CI gates fail closed until re-run.
        con.execute("DELETE FROM risk_assessments")
        con.execute("DELETE FROM correlations")
        con.execute("DELETE FROM service_inventory")
        for row in rows:
            con.execute(
                """
                INSERT INTO service_inventory (
                    service_name, endpoint_pattern, host_pattern, owner, image_ref, repo_path,
                    exposure, system_type, data_retention_years, migration_years, criticality,
                    notes, priority_order
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                list(row),
            )

    return len(rows)
