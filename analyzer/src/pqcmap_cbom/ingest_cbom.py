"""Ingest CycloneDX 1.6 and 1.7 CBOM JSON files (including cbomkit-theia output)."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import duckdb

from pqcmap_cbom.crypto_norm import canonical_serial, hash_public_key_spki
from pqcmap_cbom.db import transaction
from pqcmap_cbom.fs import read_bounded_regular_file

SUPPORTED_SPEC_VERSIONS = {"1.6", "1.7"}
MAX_CBOM_BYTES = 64 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_COMPONENT_DEPTH = 16
_HEX64_RE = re.compile(r"\A([0-9a-fA-F]{64})\Z", re.ASCII)
_PEDIGREE_COMPONENT_KEYS = ("ancestors", "descendants", "variants")


def _strict_opt_str(val: object, field: str) -> str | None:
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"CBOM field {field!r} must be a string, got {type(val).__name__}")
    return val


def _strict_opt_dict(val: object, field: str) -> dict:
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise ValueError(f"CBOM field {field!r} must be an object, got {type(val).__name__}")
    return val


def _normalize_sha256(value: str | None) -> str | None:
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if s.lower().startswith("sha256:"):
        s = s[7:].strip()
    elif s.lower().startswith("sha-256:"):
        s = s[8:].strip()
    if ":" in s:
        s = s.replace(":", "")
    m = _HEX64_RE.match(s)
    if not m:
        return None
    return f"sha256:{m.group(1).lower()}"


def _first_sha256_hash(obj: object) -> str | None:
    entries = [obj] if isinstance(obj, dict) else (obj if isinstance(obj, list) else [])
    for entry in entries:
        if isinstance(entry, dict) and str(entry.get("alg", "")).upper() == "SHA-256":
            norm = _normalize_sha256(entry.get("content"))
            if norm:
                return norm
    return None


def _extract_hashes(comp: dict, cert: dict, mat: dict) -> tuple[str | None, str | None]:
    cert_sha: str | None = None
    spki_sha: str | None = None

    cp = comp.get("cryptoProperties")
    asset_type = cp.get("assetType") if isinstance(cp, dict) else None
    raw_mat_type = mat.get("type")
    is_pubkey_mat = (
        asset_type == "related-crypto-material"
        and isinstance(raw_mat_type, str)
        and raw_mat_type.strip().lower() in {"public-key", "publickey"}
    )

    if not is_pubkey_mat:
        cert_sha = _first_sha256_hash(comp.get("hashes"))
        # Official CycloneDX 1.7 certificate/material fingerprint objects.
        for block in (cert, mat):
            if cert_sha is None:
                cert_sha = _first_sha256_hash(block.get("fingerprint"))

    for prop in comp.get("properties") or []:
        if not isinstance(prop, dict):
            continue
        pname = str(prop.get("name", "")).lower()
        pval = prop.get("value")
        if not isinstance(pval, str):
            continue
        if "spki" in pname and "sha256" in pname:
            norm = _normalize_sha256(pval)
            if norm:
                spki_sha = norm
        elif is_pubkey_mat and pname == "fingerprint:sha256":
            norm = _normalize_sha256(pval)
            if norm and spki_sha is None:
                spki_sha = norm
        elif pname in {
            "cert:sha256",
            "certificate:sha256",
            "pqcmap:cert_sha256",
            "fingerprint:sha256",
        }:
            norm = _normalize_sha256(pval)
            if norm and cert_sha is None:
                cert_sha = norm

    if is_pubkey_mat:
        if spki_sha is None:
            spki_sha = hash_public_key_spki(mat)
        if spki_sha is None:
            spki_sha = _first_sha256_hash(mat.get("fingerprint"))
        if spki_sha is None:
            spki_sha = _first_sha256_hash(comp.get("hashes"))
    return cert_sha, spki_sha


def _extract_locations(comp: dict) -> list[str]:
    locs: list[str] = []
    evidence = comp.get("evidence")
    if isinstance(evidence, dict):
        for occ in evidence.get("occurrences") or []:
            if isinstance(occ, dict) and isinstance(occ.get("location"), str) and occ["location"]:
                locs.append(occ["location"])
    for prop in comp.get("properties") or []:
        if (
            isinstance(prop, dict)
            and str(prop.get("name", "")).lower() in {"path", "location", "file"}
            and isinstance(prop.get("value"), str)
            and prop["value"]
        ):
            locs.append(prop["value"])
    return sorted(set(locs))


def _extract_source_tool(doc: dict) -> str:
    meta = doc.get("metadata")
    if not isinstance(meta, dict):
        return "unknown"
    tools = meta.get("tools")
    if isinstance(tools, dict):
        comps = tools.get("components") or []
        if comps and isinstance(comps[0], dict):
            return str(comps[0].get("name") or "unknown")
    if isinstance(tools, list) and tools and isinstance(tools[0], dict):
        return str(tools[0].get("name") or "unknown")
    return "unknown"


def _extract_image_or_target(doc: dict) -> str | None:
    meta = doc.get("metadata")
    if not isinstance(meta, dict):
        return None
    comp = meta.get("component")
    if isinstance(comp, dict):
        return str(comp.get("purl") or comp.get("name") or "") or None
    return None


def _check_json_depth(obj: object, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iteratively verify overall JSON container nesting depth does not exceed max_depth."""
    if not isinstance(obj, (dict, list)):
        return
    stack: list[tuple[object, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"CBOM JSON nesting depth exceeds maximum of {max_depth}")
        if isinstance(cur, dict):
            for val in cur.values():
                if isinstance(val, (dict, list)):
                    if depth + 1 > max_depth:
                        raise ValueError(f"CBOM JSON nesting depth exceeds maximum of {max_depth}")
                    stack.append((val, depth + 1))
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    if depth + 1 > max_depth:
                        raise ValueError(f"CBOM JSON nesting depth exceeds maximum of {max_depth}")
                    stack.append((item, depth + 1))


def _iter_components(items: list) -> list[dict]:
    """Iteratively flatten nested components and pedigree subtrees, failing closed past depth 16."""
    out: list[dict] = []
    stack: list[tuple[object, int]] = [(item, 0) for item in reversed(items)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_COMPONENT_DEPTH:
            raise ValueError(
                f"CBOM component nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
            )
        if not isinstance(item, dict):
            raise ValueError(f"CBOM component entry must be an object, got {type(item).__name__}")
        out.append(item)

        child_lists: list[list] = []
        sub = item.get("components")
        if sub is not None:
            if not isinstance(sub, list):
                raise ValueError(
                    f"CBOM nested 'components' must be a list, got {type(sub).__name__}"
                )
            if sub:
                child_lists.append(sub)

        ped = item.get("pedigree")
        if ped is not None:
            if not isinstance(ped, dict):
                raise ValueError(f"CBOM 'pedigree' must be an object, got {type(ped).__name__}")
            for ped_key in _PEDIGREE_COMPONENT_KEYS:
                ped_sub = ped.get(ped_key)
                if ped_sub is not None:
                    if not isinstance(ped_sub, list):
                        raise ValueError(
                            f"CBOM pedigree.{ped_key!r} must be a list, "
                            f"got {type(ped_sub).__name__}"
                        )
                    if ped_sub:
                        child_lists.append(ped_sub)

        if child_lists:
            if depth + 1 > MAX_COMPONENT_DEPTH:
                raise ValueError(
                    f"CBOM component nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
                )
            for clist in reversed(child_lists):
                for child in reversed(clist):
                    stack.append((child, depth + 1))
    return out


def _strip_nested_crypto_assets(comp: dict) -> dict:
    """Return a copy of comp with nested cryptographic-asset children stripped iteratively."""

    def _base_copy(src_node: dict) -> dict:
        return {k: v for k, v in src_node.items() if k not in {"components", "pedigree"}}

    def _has_nested_components(src_node: dict) -> bool:
        if isinstance(src_node.get("components"), list) and src_node["components"]:
            return True
        ped_obj = src_node.get("pedigree")
        if isinstance(ped_obj, dict):
            return any(
                isinstance(ped_obj.get(pk), list) and ped_obj[pk] for pk in _PEDIGREE_COMPONENT_KEYS
            )
        return False

    root: dict = _base_copy(comp)
    stack: list[tuple[dict, dict, int]] = [(comp, root, 0)]
    while stack:
        src, dst, depth = stack.pop()
        if depth > MAX_COMPONENT_DEPTH:
            raise ValueError(
                f"CBOM component nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
            )
        sub = src.get("components")
        if isinstance(sub, list):
            if sub and depth + 1 > MAX_COMPONENT_DEPTH:
                raise ValueError(
                    f"CBOM component nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
                )
            kept: list[dict] = []
            for child in sub:
                if not isinstance(child, dict):
                    continue
                if child.get("type") == "cryptographic-asset":
                    continue
                child_copy = _base_copy(child)
                kept.append(child_copy)
                if _has_nested_components(child):
                    stack.append((child, child_copy, depth + 1))
                elif isinstance(child.get("pedigree"), dict):
                    child_copy["pedigree"] = dict(child["pedigree"])
            if kept:
                dst["components"] = kept

        ped = src.get("pedigree")
        if isinstance(ped, dict):
            ped_copy: dict = {
                pk: pv for pk, pv in ped.items() if pk not in _PEDIGREE_COMPONENT_KEYS
            }
            for ped_key in _PEDIGREE_COMPONENT_KEYS:
                ped_list = ped.get(ped_key)
                if not isinstance(ped_list, list):
                    continue
                if ped_list and depth + 1 > MAX_COMPONENT_DEPTH:
                    raise ValueError(
                        f"CBOM component nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
                    )
                kept_ped: list[dict] = []
                for child in ped_list:
                    if not isinstance(child, dict):
                        continue
                    if child.get("type") == "cryptographic-asset":
                        continue
                    child_copy = _base_copy(child)
                    kept_ped.append(child_copy)
                    if _has_nested_components(child):
                        stack.append((child, child_copy, depth + 1))
                    elif isinstance(child.get("pedigree"), dict):
                        child_copy["pedigree"] = dict(child["pedigree"])
                if kept_ped:
                    ped_copy[ped_key] = kept_ped
            if ped_copy:
                dst["pedigree"] = ped_copy
    return root


def _check_service_depth(items: list) -> None:
    """Iteratively enforce MAX_COMPONENT_DEPTH across recursive CycloneDX service subtrees."""
    stack: list[tuple[object, int]] = [(item, 0) for item in reversed(items)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_COMPONENT_DEPTH:
            raise ValueError(
                f"CBOM service nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
            )
        if not isinstance(item, dict):
            raise ValueError(f"CBOM service entry must be an object, got {type(item).__name__}")
        sub = item.get("services")
        if sub is not None:
            if not isinstance(sub, list):
                raise ValueError(
                    f"CBOM nested 'services' must be a list, got {type(sub).__name__}"
                )
            if sub:
                if depth + 1 > MAX_COMPONENT_DEPTH:
                    raise ValueError(
                        f"CBOM service nesting depth exceeds maximum of {MAX_COMPONENT_DEPTH}"
                    )
                for child in reversed(sub):
                    stack.append((child, depth + 1))


def _validate_dependencies(raw_deps: object) -> list[dict[str, object]]:
    """Validate CycloneDX top-level 'dependencies' entries (ref + optional dependsOn/provides)."""
    if raw_deps is None:
        return []
    if not isinstance(raw_deps, list):
        raise ValueError(f"CBOM 'dependencies' must be a list, got {type(raw_deps).__name__}")
    out: list[dict[str, object]] = []
    for idx, entry in enumerate(raw_deps):
        if not isinstance(entry, dict):
            raise ValueError(
                f"CBOM dependencies[{idx}] must be an object, got {type(entry).__name__}"
            )
        ref = entry.get("ref")
        if not isinstance(ref, str) or not ref:
            raise ValueError(f"CBOM dependencies[{idx}].ref must be a non-empty string")
        norm: dict[str, object] = {"ref": ref}
        if "dependsOn" in entry and entry["dependsOn"] is not None:
            deps_on = entry["dependsOn"]
            if not isinstance(deps_on, list):
                raise ValueError(
                    f"CBOM dependencies[{idx}].dependsOn must be a list, "
                    f"got {type(deps_on).__name__}"
                )
            for d_idx, dep_ref in enumerate(deps_on):
                if not isinstance(dep_ref, str) or not dep_ref:
                    raise ValueError(
                        f"CBOM dependencies[{idx}].dependsOn[{d_idx}] must be a non-empty string"
                    )
            norm["dependsOn"] = list(deps_on)
        if "provides" in entry and entry["provides"] is not None:
            provides = entry["provides"]
            if not isinstance(provides, list):
                raise ValueError(
                    f"CBOM dependencies[{idx}].provides must be a list, "
                    f"got {type(provides).__name__}"
                )
            for p_idx, prov_ref in enumerate(provides):
                if not isinstance(prov_ref, str) or not prov_ref:
                    raise ValueError(
                        f"CBOM dependencies[{idx}].provides[{p_idx}] must be a non-empty string"
                    )
            norm["provides"] = list(provides)
        out.append(norm)
    return out


def _validate_extra_component_trees(doc: dict) -> None:
    """Enforce MAX_COMPONENT_DEPTH across all secondary CycloneDX component & service subtrees."""
    top_services = doc.get("services")
    if top_services is not None:
        if not isinstance(top_services, list):
            raise ValueError(
                f"CBOM 'services' must be a list, got {type(top_services).__name__}"
            )
        _check_service_depth(top_services)

    meta = doc.get("metadata")
    if isinstance(meta, dict):
        meta_comp = meta.get("component")
        if isinstance(meta_comp, dict):
            _iter_components([meta_comp])
        meta_tools = meta.get("tools")
        if isinstance(meta_tools, dict):
            tool_comps = meta_tools.get("components")
            if tool_comps is not None:
                if not isinstance(tool_comps, list):
                    raise ValueError(
                        "CBOM 'metadata.tools.components' must be a list, "
                        f"got {type(tool_comps).__name__}"
                    )
                _iter_components(tool_comps)
            tool_svcs = meta_tools.get("services")
            if tool_svcs is not None:
                if not isinstance(tool_svcs, list):
                    raise ValueError(
                        "CBOM 'metadata.tools.services' must be a list, "
                        f"got {type(tool_svcs).__name__}"
                    )
                _check_service_depth(tool_svcs)

    decls = doc.get("declarations")
    if isinstance(decls, dict):
        targets = decls.get("targets")
        if isinstance(targets, dict):
            if isinstance(targets.get("components"), list):
                _iter_components(targets["components"])
            decl_svcs = targets.get("services")
            if decl_svcs is not None:
                if not isinstance(decl_svcs, list):
                    raise ValueError(
                        "CBOM 'declarations.targets.services' must be a list, "
                        f"got {type(decl_svcs).__name__}"
                    )
                _check_service_depth(decl_svcs)

    annots = doc.get("annotations")
    if isinstance(annots, list):
        for ann in annots:
            if isinstance(ann, dict):
                annotator = ann.get("annotator")
                if isinstance(annotator, dict):
                    if isinstance(annotator.get("component"), dict):
                        _iter_components([annotator["component"]])
                    ann_svc = annotator.get("service")
                    if ann_svc is not None:
                        if not isinstance(ann_svc, dict):
                            raise ValueError(
                                "CBOM 'annotations[*].annotator.service' must be an object, "
                                f"got {type(ann_svc).__name__}"
                            )
                        _check_service_depth([ann_svc])

    vulns = doc.get("vulnerabilities")
    if isinstance(vulns, list):
        for vuln in vulns:
            if isinstance(vuln, dict):
                vtools = vuln.get("tools")
                if isinstance(vtools, dict):
                    if isinstance(vtools.get("components"), list):
                        _iter_components(vtools["components"])
                    v_svcs = vtools.get("services")
                    if v_svcs is not None:
                        if not isinstance(v_svcs, list):
                            raise ValueError(
                                "CBOM 'vulnerabilities[*].tools.services' must be a list, "
                                f"got {type(v_svcs).__name__}"
                            )
                        _check_service_depth(v_svcs)

    formulation = doc.get("formulation")
    if isinstance(formulation, list):
        for formula in formulation:
            if isinstance(formula, dict):
                if isinstance(formula.get("components"), list):
                    _iter_components(formula["components"])
                f_svcs = formula.get("services")
                if f_svcs is not None:
                    if not isinstance(f_svcs, list):
                        raise ValueError(
                            "CBOM 'formulation[*].services' must be a list, "
                            f"got {type(f_svcs).__name__}"
                        )
                    _check_service_depth(f_svcs)


def ingest_cbom_file(
    con: duckdb.DuckDBPyConnection,
    path: str | Path,
    *,
    import_id: str | None = None,
    replace: bool = False,
) -> tuple[str, int]:
    """Parse, schema-validate, and persist cryptographic-asset components from a CycloneDX CBOM."""
    from pqcmap_cbom.export_cbom import validate_cyclonedx

    p = Path(path)
    raw = read_bounded_regular_file(p, MAX_CBOM_BYTES, "CBOM")

    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid CBOM JSON in {p}: {exc}") from exc

    if not isinstance(doc, dict):
        raise ValueError("CBOM JSON root must be an object")
    _check_json_depth(doc, MAX_JSON_DEPTH)
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError(f"unsupported bomFormat {doc.get('bomFormat')!r} (expected 'CycloneDX')")
    spec_ver = doc.get("specVersion")
    if not isinstance(spec_ver, str) or spec_ver not in SUPPORTED_SPEC_VERSIONS:
        raise ValueError(
            f"unsupported CycloneDX specVersion {spec_ver!r} "
            f"(allowed: {sorted(SUPPORTED_SPEC_VERSIONS)})"
        )

    raw_components = doc.get("components")
    if raw_components is None:
        raw_components = []
    elif not isinstance(raw_components, list):
        raise ValueError("CBOM 'components' must be a list")

    # Enforce strict component & service depth bounds before schema validation.
    flat_components = _iter_components(raw_components)
    _validate_extra_component_trees(doc)
    dependencies = _validate_dependencies(doc.get("dependencies"))
    dependencies_json = json.dumps(dependencies, sort_keys=True)

    try:
        validate_cyclonedx(doc, spec_ver)
    except RecursionError as exc:
        raise ValueError(f"CBOM nesting depth exceeded during schema validation: {exc}") from exc

    if not import_id:
        digest = hashlib.sha256(raw).hexdigest()[:12]
        import_id = f"cbom-{digest}"

    source_tool = _extract_source_tool(doc)
    image_or_target = _extract_image_or_target(doc)
    now_iso = datetime.now(UTC).isoformat()

    assets_to_insert: list[tuple] = []
    seen_refs: set[str] = set()
    for idx, comp in enumerate(flat_components):
        if comp.get("type") != "cryptographic-asset":
            continue
        cp = _strict_opt_dict(comp.get("cryptoProperties"), "component.cryptoProperties")
        asset_type = _strict_opt_str(cp.get("assetType"), "cryptoProperties.assetType") or "unknown"
        raw_bom_ref = _strict_opt_str(comp.get("bom-ref"), "component.bom-ref")
        base_ref = raw_bom_ref or f"asset-{idx}"
        bom_ref = base_ref
        suffix = 1
        while bom_ref in seen_refs:
            bom_ref = f"{base_ref}-{suffix}"
            suffix += 1
        seen_refs.add(bom_ref)

        alg = _strict_opt_dict(
            cp.get("algorithmProperties"), "cryptoProperties.algorithmProperties"
        )
        cert = _strict_opt_dict(
            cp.get("certificateProperties"), "cryptoProperties.certificateProperties"
        )
        proto = _strict_opt_dict(
            cp.get("protocolProperties"), "cryptoProperties.protocolProperties"
        )
        mat = _strict_opt_dict(
            cp.get("relatedCryptoMaterialProperties"),
            "cryptoProperties.relatedCryptoMaterialProperties",
        )

        comp_name = _strict_opt_str(comp.get("name"), "component.name") or bom_ref
        oid = _strict_opt_str(cp.get("oid"), "cryptoProperties.oid")
        primitive = _strict_opt_str(alg.get("primitive"), "algorithmProperties.primitive")
        param_set = _strict_opt_str(
            alg.get("parameterSetIdentifier"), "algorithmProperties.parameterSetIdentifier"
        )
        subject_name = _strict_opt_str(cert.get("subjectName"), "certificateProperties.subjectName")
        issuer_name = _strict_opt_str(cert.get("issuerName"), "certificateProperties.issuerName")
        serial_str = _strict_opt_str(cert.get("serialNumber"), "certificateProperties.serialNumber")
        proto_type = _strict_opt_str(proto.get("type"), "protocolProperties.type")
        proto_ver = _strict_opt_str(proto.get("version"), "protocolProperties.version")

        cert_sha, spki_sha = _extract_hashes(comp, cert, mat)

        key_size: int | None = None
        raw_size = mat.get("size")
        if raw_size is not None:
            if isinstance(raw_size, bool) or not isinstance(raw_size, int):
                raise ValueError(
                    "CBOM field 'relatedCryptoMaterialProperties.size' must be an integer, "
                    f"got {type(raw_size).__name__}"
                )
            key_size = raw_size
        elif param_set and param_set.isascii() and param_set.isdigit():
            key_size = int(param_set)

        serial_raw = canonical_serial(serial_str)
        locs = _extract_locations(comp)
        stripped_comp = _strip_nested_crypto_assets(comp)

        assets_to_insert.append(
            (
                import_id,
                bom_ref,
                comp_name,
                asset_type,
                oid,
                primitive,
                param_set,
                key_size,
                cert_sha,
                spki_sha,
                subject_name,
                issuer_name,
                serial_raw,
                proto_type,
                proto_ver,
                json.dumps(locs),
                json.dumps(stripped_comp, sort_keys=True),
            )
        )

    with transaction(con):
        exists = con.execute(
            "SELECT 1 FROM cbom_imports WHERE import_id = ?", [import_id]
        ).fetchone()
        if exists is not None:
            if not replace:
                raise ValueError(
                    f"import_id {import_id!r} already exists (pass --replace to overwrite)"
                )
            con.execute("DELETE FROM cbom_assets WHERE import_id = ?", [import_id])
            con.execute("DELETE FROM cbom_imports WHERE import_id = ?", [import_id])

        # Invalidate all cached correlations on both fresh inserts and --replace so stale
        # correlations rows never mask newly ingested CBOM assets against CI gates.
        con.execute("DELETE FROM correlations")

        con.execute(
            """
            INSERT INTO cbom_imports (
                import_id, source_tool, spec_version, source_path, image_or_target,
                imported_at, dependencies_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                import_id,
                source_tool,
                spec_ver,
                str(p),
                image_or_target,
                now_iso,
                dependencies_json,
            ],
        )
        for row in assets_to_insert:
            con.execute(
                """
                INSERT INTO cbom_assets (
                    import_id, bom_ref, name, asset_type, oid, primitive, parameter_set,
                    key_size, cert_sha256, spki_sha256, subject_name, issuer_name, serial_hex,
                    protocol_type, protocol_version, locations_json, raw_component_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                list(row),
            )

    return import_id, len(assets_to_insert)
