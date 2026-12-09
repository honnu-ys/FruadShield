"""End-to-end unit tests for Permanent Fund Token tracing rules."""

import unittest

from backend.ledger import make_stable_token_id, trace_token_graph


class TestFundTokenTracing(unittest.TestCase):
    def test_10k_split_6k_4k_and_3k_cashout_counted_once(self):
        token_id = make_stable_token_id("CMP-2026-1001", "TXN-SRC-10000", "INR")
        txns = [
            {
                "txn_ref": "TXN-HOP-6000",
                "from_alias": "ACCT-VICTIM-8A2F",
                "to_alias": "ACCT-MULE-3C91",
                "amount_minor": 600000,
                "currency": "INR",
                "txn_timestamp": "2026-12-09T09:05:00Z",
                "txn_type": "TRANSFER",
            },
            {
                "txn_ref": "TXN-HOP-4000",
                "from_alias": "ACCT-VICTIM-8A2F",
                "to_alias": "ACCT-MULE-9F12",
                "amount_minor": 400000,
                "currency": "INR",
                "txn_timestamp": "2026-12-09T09:06:00Z",
                "txn_type": "TRANSFER",
            },
            {
                "txn_ref": "TXN-ATM-3000",
                "from_alias": "ACCT-MULE-3C91",
                "to_alias": "CASH-ATM-7D04",
                "amount_minor": 300000,
                "currency": "INR",
                "txn_timestamp": "2026-12-09T09:12:00Z",
                "txn_type": "CASH_OUT",
            },
        ]

        graph = trace_token_graph(
            token_id=token_id,
            source_txn_ref="TXN-SRC-10000",
            source_account_alias="ACCT-VICTIM-8A2F",
            disputed_amount_minor=1000000,
            currency="INR",
            raw_transactions=txns,
        )

        self.assertEqual(graph["disputed_amount_minor"], 1000000)
        self.assertEqual(graph["traced_amount_minor"], 1000000)
        self.assertEqual(graph["untraced_amount_minor"], 0)
        self.assertEqual(graph["recorded_cash_out_minor"], 300000)

        # Verify duplicate ingestion does not double count
        graph_dup = trace_token_graph(
            token_id=token_id,
            source_txn_ref="TXN-SRC-10000",
            source_account_alias="ACCT-VICTIM-8A2F",
            disputed_amount_minor=1000000,
            currency="INR",
            raw_transactions=txns + [txns[2]],
        )
        self.assertEqual(graph_dup["recorded_cash_out_minor"], 300000)
        self.assertEqual(len(graph_dup["edges"]), 3)

    def test_out_of_order_import_produces_identical_graph(self):
        token_id = make_stable_token_id("CMP-2026-1001", "TXN-SRC-10000", "INR")
        out_of_order = [
            {
                "txn_ref": "TXN-ATM-3000",
                "from_alias": "ACCT-MULE-3C91",
                "to_alias": "CASH-ATM-7D04",
                "amount_minor": 300000,
                "currency": "INR",
                "txn_timestamp": "2026-12-09T09:12:00Z",
                "txn_type": "CASH_OUT",
            },
            {
                "txn_ref": "TXN-HOP-6000",
                "from_alias": "ACCT-VICTIM-8A2F",
                "to_alias": "ACCT-MULE-3C91",
                "amount_minor": 600000,
                "currency": "INR",
                "txn_timestamp": "2026-12-09T09:05:00Z",
                "txn_type": "TRANSFER",
            },
        ]
        graph = trace_token_graph(
            token_id=token_id,
            source_txn_ref="TXN-SRC-10000",
            source_account_alias="ACCT-VICTIM-8A2F",
            disputed_amount_minor=1000000,
            currency="INR",
            raw_transactions=out_of_order,
        )
        self.assertEqual(graph["traced_amount_minor"], 600000)
        self.assertEqual(graph["untraced_amount_minor"], 400000)
        self.assertEqual(graph["recorded_cash_out_minor"], 300000)

    def test_mixed_funds_marked_inferred(self):
        token_id = make_stable_token_id("CMP-MIX", "TXN-MIX", "INR")
        txns = [
            {
                "txn_ref": "T1",
                "from_alias": "ACCT-SRC",
                "to_alias": "ACCT-MULE",
                "amount_minor": 600000,
                "txn_timestamp": "2026-12-09T09:00:00Z",
                "txn_type": "TRANSFER",
            },
            {
                "txn_ref": "T-CLEAN",
                "from_alias": "ACCT-CLEAN-OTHER",
                "to_alias": "ACCT-MULE",
                "amount_minor": 600000,
                "txn_timestamp": "2026-12-09T09:01:00Z",
                "txn_type": "TRANSFER",
            },
            {
                "txn_ref": "T2",
                "from_alias": "ACCT-MULE",
                "to_alias": "ACCT-NEXT",
                "amount_minor": 400000,
                "txn_timestamp": "2026-12-09T09:05:00Z",
                "txn_type": "TRANSFER",
            },
        ]
        graph = trace_token_graph(
            token_id=token_id,
            source_txn_ref="TXN-MIX",
            source_account_alias="ACCT-SRC",
            disputed_amount_minor=600000,
            currency="INR",
            raw_transactions=txns,
        )
        t2 = [e for e in graph["edges"] if e["txn_ref"] == "T2"][0]
        self.assertEqual(t2["attribution_type"], "INFERRED")
        self.assertEqual(t2["attributed_minor"], 200000)


if __name__ == "__main__":
    unittest.main()
