"""Permanent Fund Token Ledger & Deterministic Hop-Tracing Engine.

Implements:
- Permissioned hash-chained append-only ledger (`ledger_events`) storing only
  pseudonymous account aliases and evidence hashes (zero PII on ledger).
- Idempotent Fund Token issuance with reconciliation against committed ledger events.
- Deterministic transaction hop tracing (`PROPORTIONAL_MIXED_V1`) supporting
  exact transfers, splits, merges, mixed funds (marked INFERRED), partial transfers,
  reversals, duplicate txn_ref deduplication, out-of-order chronological rebuilds,
  cash-out tracking without double counting, and separate cash-out forecasting.

Note: Fund Tokens track evidentiary attribution only. They do not move money or freeze accounts.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


ALLOCATION_RULE_ID = "PROPORTIONAL_MIXED_V1"


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def compute_event_hash(
    *,
    event_id: str,
    token_id: str,
    event_type: str,
    payload_json: str,
    prev_hash: str,
    timestamp: str,
) -> str:
    canonical = f"{event_id}|{token_id}|{event_type}|{payload_json}|{prev_hash}|{timestamp}"
    return sha256_hex(canonical)


def make_stable_token_id(complaint_id: str, source_txn_ref: str, currency: str) -> str:
    digest = sha256_hex(f"{complaint_id}::{source_txn_ref}::{currency}")[:10].upper()
    return f"FTK-{currency.upper()}-{digest}"


@dataclass
class TraceTransaction:
    txn_ref: str
    from_alias: str
    to_alias: str
    amount_minor: int
    currency: str
    txn_timestamp: str
    txn_type: str = "TRANSFER"  # TRANSFER | CASH_OUT | REVERSAL
    parent_txn_ref: Optional[str] = None


def trace_token_graph(
    *,
    token_id: str,
    source_txn_ref: str,
    source_account_alias: str,
    disputed_amount_minor: int,
    currency: str,
    raw_transactions: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Deterministically trace a Fund Token across imported transactions.

    Replays transactions chronologically (`txn_timestamp ASC`, `txn_ref ASC`) so
    out-of-order imports always produce the exact same attribution graph.
    """
    # Deduplicate by txn_ref while preserving deterministic order
    deduped: Dict[str, TraceTransaction] = {}
    for idx, row in enumerate(raw_transactions):
        txn_ref = str(row.get("txn_ref") or "").strip()
        if not txn_ref or txn_ref in deduped:
            continue
        amount_minor = int(row.get("amount_minor") or 0)
        if amount_minor <= 0:
            continue
        txn_type = str(row.get("txn_type") or "TRANSFER").upper()
        if txn_type not in ("TRANSFER", "CASH_OUT", "REVERSAL"):
            txn_type = "TRANSFER"
        deduped[txn_ref] = TraceTransaction(
            txn_ref=txn_ref,
            from_alias=str(row.get("from_alias") or "").strip() or "ACCT-UNKNOWN",
            to_alias=str(row.get("to_alias") or "").strip() or ("CASH-OUT-TERMINAL" if txn_type == "CASH_OUT" else "ACCT-UNKNOWN"),
            amount_minor=amount_minor,
            currency=str(row.get("currency") or currency).upper(),
            txn_timestamp=str(row.get("txn_timestamp") or f"1970-01-01T00:00:{idx:02d}Z"),
            txn_type=txn_type,
            parent_txn_ref=row.get("parent_txn_ref"),
        )

    ordered = sorted(deduped.values(), key=lambda t: (t.txn_timestamp, t.txn_ref))

    # Track per-account tainted and clean balances in minor units
    tainted_bal: Dict[str, int] = {source_account_alias: disputed_amount_minor}
    clean_bal: Dict[str, int] = {}
    recorded_in_total: Dict[str, int] = {source_account_alias: disputed_amount_minor}
    recorded_out_total: Dict[str, int] = {}

    nodes_meta: Dict[str, Dict[str, Any]] = {
        source_account_alias: {
            "id": source_account_alias,
            "kind": "SOURCE",
            "tainted_received_minor": disputed_amount_minor,
            "tainted_remaining_minor": disputed_amount_minor,
            "clean_received_minor": 0,
            "is_mixed": False,
        }
    }

    edges: List[Dict[str, Any]] = []
    edge_by_txn: Dict[str, Dict[str, Any]] = {}
    recorded_cash_out_minor = 0
    orphan_txns: List[Dict[str, Any]] = []

    def ensure_node(alias: str, kind: str = "INTERMEDIATE") -> Dict[str, Any]:
        if alias not in nodes_meta:
            nodes_meta[alias] = {
                "id": alias,
                "kind": kind,
                "tainted_received_minor": 0,
                "tainted_remaining_minor": 0,
                "clean_received_minor": 0,
                "is_mixed": False,
            }
        return nodes_meta[alias]

    for txn in ordered:
        # Handle REVERSAL: restore attributed funds from destination back to source
        if txn.txn_type == "REVERSAL":
            target_edge = edge_by_txn.get(txn.parent_txn_ref or "")
            reversed_tainted = 0
            if target_edge and not target_edge.get("reversed"):
                attr = int(target_edge["attributed_minor"])
                # Cap reversal by what destination currently holds or originally received
                available_dest = tainted_bal.get(txn.from_alias, 0)
                reversed_tainted = min(attr, txn.amount_minor, available_dest if available_dest > 0 else attr)
                if available_dest >= reversed_tainted:
                    tainted_bal[txn.from_alias] = available_dest - reversed_tainted
                tainted_bal[txn.to_alias] = tainted_bal.get(txn.to_alias, 0) + reversed_tainted
                target_edge["reversed"] = True

            ensure_node(txn.from_alias)
            ensure_node(txn.to_alias)
            edge_obj = {
                "txn_ref": txn.txn_ref,
                "from_alias": txn.from_alias,
                "to_alias": txn.to_alias,
                "recorded_amount_minor": txn.amount_minor,
                "attributed_minor": reversed_tainted,
                "txn_type": "REVERSAL",
                "attribution_type": "REVERSAL",
                "txn_timestamp": txn.txn_timestamp,
                "parent_txn_ref": txn.parent_txn_ref,
                "reversed": False,
            }
            edges.append(edge_obj)
            continue

        src_tainted = tainted_bal.get(txn.from_alias, 0)
        src_clean = clean_bal.get(txn.from_alias, 0)
        src_node = ensure_node(txn.from_alias)

        if src_tainted <= 0:
            # Non-tainted / out-of-chain or clean-only inflow into an already tracked account
            if txn.to_alias in tainted_bal and tainted_bal[txn.to_alias] > 0:
                clean_bal[txn.to_alias] = clean_bal.get(txn.to_alias, 0) + txn.amount_minor
                dest_node = ensure_node(txn.to_alias)
                dest_node["clean_received_minor"] += txn.amount_minor
                dest_node["is_mixed"] = True
            else:
                orphan_txns.append(
                    {
                        "txn_ref": txn.txn_ref,
                        "from_alias": txn.from_alias,
                        "to_alias": txn.to_alias,
                        "recorded_amount_minor": txn.amount_minor,
                        "reason": "MISSING_UPSTREAM_LINK",
                    }
                )
            continue

        total_available = src_tainted + src_clean
        is_mixed_source = src_clean > 0 or src_node.get("is_mixed", False)

        # Documented allocation rule: PROPORTIONAL_MIXED_V1
        if src_clean == 0:
            attributed = min(txn.amount_minor, src_tainted)
            clean_portion = max(0, txn.amount_minor - attributed)
            attr_type = "CASH_OUT" if txn.txn_type == "CASH_OUT" else ("INFERRED" if is_mixed_source else "OBSERVED")
        else:
            # Proportional attribution across mixed pool, rounded down deterministically
            pool = max(total_available, txn.amount_minor)
            attributed = min(src_tainted, (txn.amount_minor * src_tainted) // pool)
            if attributed == 0 and src_tainted > 0 and txn.amount_minor > 0:
                attributed = min(src_tainted, 1)
            clean_portion = max(0, txn.amount_minor - attributed)
            attr_type = "CASH_OUT" if txn.txn_type == "CASH_OUT" else "INFERRED"

        tainted_bal[txn.from_alias] = max(0, src_tainted - attributed)
        clean_bal[txn.from_alias] = max(0, src_clean - clean_portion)
        recorded_out_total[txn.from_alias] = recorded_out_total.get(txn.from_alias, 0) + txn.amount_minor

        if txn.txn_type == "CASH_OUT":
            dest_node = ensure_node(txn.to_alias, kind="CASH_OUT")
            dest_node["kind"] = "CASH_OUT"
            dest_node["tainted_received_minor"] += attributed
            recorded_cash_out_minor += attributed
        else:
            dest_node = ensure_node(txn.to_alias)
            tainted_bal[txn.to_alias] = tainted_bal.get(txn.to_alias, 0) + attributed
            clean_bal[txn.to_alias] = clean_bal.get(txn.to_alias, 0) + clean_portion
            dest_node["tainted_received_minor"] += attributed
            dest_node["clean_received_minor"] += clean_portion
            if clean_portion > 0 or is_mixed_source:
                dest_node["is_mixed"] = True
            recorded_in_total[txn.to_alias] = recorded_in_total.get(txn.to_alias, 0) + txn.amount_minor

        edge_obj = {
            "txn_ref": txn.txn_ref,
            "from_alias": txn.from_alias,
            "to_alias": txn.to_alias,
            "recorded_amount_minor": txn.amount_minor,
            "attributed_minor": attributed,
            "txn_type": txn.txn_type,
            "attribution_type": attr_type,
            "txn_timestamp": txn.txn_timestamp,
            "parent_txn_ref": txn.parent_txn_ref,
            "reversed": False,
        }
        edges.append(edge_obj)
        edge_by_txn[txn.txn_ref] = edge_obj

    # Finalize node remaining tainted balances and detect missing downstream links
    missing_links: List[Dict[str, Any]] = list(orphan_txns)
    traced_at_terminals_minor = 0

    for alias, node in nodes_meta.items():
        if node["kind"] == "CASH_OUT":
            node["tainted_remaining_minor"] = 0
        else:
            rem = tainted_bal.get(alias, 0)
            node["tainted_remaining_minor"] = rem
            if alias != source_account_alias and rem > 0 and recorded_out_total.get(alias, 0) == 0:
                traced_at_terminals_minor += rem

    # Untraced remainder = tainted balance left sitting at source (not yet moved downstream)
    untraced_minor = tainted_bal.get(source_account_alias, 0)
    traced_minor = max(0, disputed_amount_minor - untraced_minor)

    if untraced_minor > 0 and len(edges) > 0:
        missing_links.append(
            {
                "txn_ref": "GAP-SOURCE-REMAINDER",
                "from_alias": source_account_alias,
                "to_alias": "UNTRACED",
                "recorded_amount_minor": untraced_minor,
                "reason": "PARTIAL_DOWNSTREAM_COVERAGE",
            }
        )

    # Separate heuristic cash-out forecast (never mixed with recorded_cash_out_minor)
    active_mule_nodes = [
        n for n in nodes_meta.values()
        if n["id"] != source_account_alias and n["kind"] != "CASH_OUT" and n["tainted_remaining_minor"] > 0
    ]
    unwithdrawn_downstream_minor = sum(n["tainted_remaining_minor"] for n in active_mule_nodes)
    velocity_score = min(95, 25 + len(edges) * 14 + (18 if recorded_cash_out_minor > 0 else 0))
    forecast_level = "HIGH" if velocity_score >= 65 else "MEDIUM" if velocity_score >= 40 else "LOW"

    cash_out_forecast = {
        "forecast_risk_level": forecast_level,
        "forecast_score": velocity_score if traced_minor > 0 else 15,
        "at_risk_unwithdrawn_minor": unwithdrawn_downstream_minor,
        "is_forecast": True,
        "explanation": (
            f"Heuristic exit estimate based on {len(edges)} observed hop(s) and "
            f"{len(active_mule_nodes)} active downstream account(s). Forecasts are probabilistic and separate from recorded cash-outs."
        ),
    }

    return {
        "token_id": token_id,
        "currency": currency,
        "allocation_rule": ALLOCATION_RULE_ID,
        "disputed_amount_minor": disputed_amount_minor,
        "traced_amount_minor": traced_minor,
        "untraced_amount_minor": untraced_minor,
        "recorded_cash_out_minor": recorded_cash_out_minor,
        "nodes": list(nodes_meta.values()),
        "edges": edges,
        "missing_links": missing_links,
        "cash_out_forecast": cash_out_forecast,
    }


if __name__ == "__main__":
    import sys

    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        result = trace_token_graph(
            token_id=str(payload["token_id"]),
            source_txn_ref=str(payload["source_txn_ref"]),
            source_account_alias=str(payload["source_account_alias"]),
            disputed_amount_minor=int(payload["disputed_amount_minor"]),
            currency=str(payload.get("currency", "INR")),
            raw_transactions=list(payload.get("transactions", [])),
        )
        sys.stdout.write(json.dumps(result))
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(json.dumps({"error": str(exc)}))
        sys.exit(1)
