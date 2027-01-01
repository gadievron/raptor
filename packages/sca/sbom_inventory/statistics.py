"""Offline inventory distributions with explicit scopes and overlapping operands."""
from functools import lru_cache

from core.license.spdx import split_compound_expression


def ecosystem(row):
    if not row.purl.startswith("pkg:"):
        return "unidentified"
    return row.purl[4:].split("/", 1)[0]


def statistics(inventory, records):
    @lru_cache(maxsize=128)
    def claim_operands(claim):
        expression = claim.replace("(", " ").replace(")", " ")
        parts = split_compound_expression(expression)
        return frozenset(parts) if parts else (claim.strip(),)

    def accumulate():
        counts = {}
        for row in records:
            scope = row.scope
            if scope not in counts:
                counts[scope] = {"records": 0, "license_expressions": {}, "license_operands": {},
                                 "ecosystems": {}, "notice_status": {}, "unresolved_declarations": 0}
            group = counts[scope]
            group["records"] += 1
            group["unresolved_declarations"] += row.declaration_missing
            expressions = group["license_expressions"]
            operands = group["license_operands"]
            if not row.declarations:
                expressions["not declared"] = expressions.get("not declared", 0) + 1
                operands["not declared"] = operands.get("not declared", 0) + 1
            elif len(row.declarations) == 1:
                claim = row.declarations[0]
                expressions[claim] = expressions.get(claim, 0) + 1
                for value in claim_operands(claim):
                    operands[value] = operands.get(value, 0) + 1
            else:
                values = set()
                for claim in set(row.declarations):
                    expressions[claim] = expressions.get(claim, 0) + 1
                    values.update(claim_operands(claim))
                for value in values or {"not declared"}:
                    operands[value] = operands.get(value, 0) + 1
            ecosystems = group["ecosystems"]
            name = ecosystem(row)
            ecosystems[name] = ecosystems.get(name, 0) + 1
            notices = group["notice_status"]
            status = row.notice_status
            notices[status] = notices.get(status, 0) + 1
        return counts

    scopes = dict(sorted(accumulate().items()))
    for group in scopes.values():
        for key in ("license_expressions", "license_operands", "ecosystems", "notice_status"):
            mapping = group[key]
            group[key] = {name: mapping[name] for name in sorted(mapping)}
    return {"format": "raptor-sbom-statistics", "schema_version": 1,
            "source_sha256": inventory.source_sha256, "summary": inventory.summary(), "selection_scopes": scopes,
            "limitations": ["Counts describe supplied records, not verified runtime membership.",
                            "License operands overlap for AND/OR expressions; counts are not exclusive shares.",
                            "GPL versions, exceptions and complete expressions remain separate; no Other bucket is used.",
                            "Notice statuses are recorded evidence; this operation does not re-verify text bytes."]}
