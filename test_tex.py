"""Tests for tex.py and vectors.json. Run: python3 -m unittest -v test_tex (from this folder)."""
from __future__ import annotations

import json
import os
import unittest

import tex

HERE = os.path.dirname(os.path.abspath(__file__))
ZIP320_T1 = "t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC"
ZIP320_TEX = "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte"


class Zip320Vector(unittest.TestCase):
    def test_t1_to_tex_matches_the_zip(self):
        self.assertEqual(tex.tex_from_transparent(ZIP320_T1, "main"), ZIP320_TEX)

    def test_tex_to_t1_matches_the_zip(self):
        d = tex.decode_tex(ZIP320_TEX)
        self.assertEqual(d["network"], "main")
        self.assertEqual(tex.p2pkh(d["network"], d["pubkey_hash"]), ZIP320_T1)

    def test_script_is_p2pkh(self):
        pkh = tex.decode_tex(ZIP320_TEX)["pubkey_hash"]
        self.assertEqual(tex.script_pubkey(pkh), "76a914" + pkh.hex() + "88ac")


class Errors(unittest.TestCase):
    def err(self, s):
        with self.assertRaises(tex.TexError) as c:
            tex.decode_tex(s)
        return c.exception.code

    def test_bech32_checksum_is_not_bech32m(self):
        pkh = tex.decode_tex(ZIP320_TEX)["pubkey_hash"]
        self.assertEqual(self.err(tex.bech32_encode("tex", pkh, "bech32")), "not-bech32m")

    def test_wrong_lengths(self):
        self.assertEqual(self.err(tex.bech32_encode("tex", bytes(19), "bech32m")), "bad-length")
        self.assertEqual(self.err(tex.bech32_encode("tex", bytes(21), "bech32m")), "bad-length")
        self.assertEqual(self.err(tex.bech32_encode("tex", bytes([0x1C, 0xB8]) + bytes(20), "bech32m")), "bad-length")

    def test_case_rules(self):
        self.assertEqual(tex.decode_tex(ZIP320_TEX.upper())["network"], "main")
        self.assertEqual(self.err("tex1S2rt77ggv6q989lr49rkgzmh5slsksa9khdgte"), "mixed-case")

    def test_checksum_and_charset(self):
        self.assertEqual(self.err("tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgtf"), "bad-checksum")
        self.assertEqual(self.err("tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgtb"), "invalid-char")
        self.assertEqual(self.err("texs2rt77ggv6q989lr49rkgzmh5slsksa9khdgte"), "no-separator")

    def test_hrp(self):
        pkh = bytes(range(20))
        self.assertEqual(self.err(tex.bech32_encode("zs", pkh, "bech32m")), "unknown-hrp")
        self.assertEqual(tex.decode_tex(tex.bech32_encode("textest", pkh, "bech32m"))["network"], "test")
        self.assertEqual(tex.decode_tex(tex.bech32_encode("texregtest", pkh, "bech32m"))["network"], "regtest")

    def test_excess_padding(self):
        # ZIP 173: an incomplete group at the end must be 4 bits or fewer and all zero. A 20-byte payload fills exactly
        # 32 groups, so one more group (even all zero) is excess padding. A decoder that drops leftover bits would read
        # the same key hash from a second string (librustzcash #3223).
        pkh = tex.decode_tex(ZIP320_TEX)["pubkey_hash"]
        data = tex._convertbits(pkh, 8, 5, True) + [0]
        self.assertEqual(self.err(tex.bech32_encode_data("tex", data, "bech32m")), "bad-padding")

    def test_non_zero_padding(self):
        # The other case ZIP 173 names: padding bits that are not zero. A 33rd group of value 1 (as in
        # zcash/zcash-test-vectors#139, which daira asked for) must be rejected, not truncated to the same key hash.
        pkh = tex.decode_tex(ZIP320_TEX)["pubkey_hash"]
        s = tex.bech32_encode_data("tex", tex._convertbits(pkh, 8, 5, True) + [1], "bech32m")
        self.assertEqual(s, "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9pdy4pvw")
        self.assertEqual(self.err(s), "bad-padding")

    def test_too_long(self):
        self.assertEqual(self.err(tex.bech32_encode("tex", bytes(60), "bech32m")), "too-long")

    def test_p2sh_has_no_tex_form(self):
        t3 = tex.base58check_encode(bytes([0x1C, 0xBD]) + bytes(20))
        with self.assertRaises(tex.TexError) as c:
            tex.tex_from_transparent(t3, "main")
        self.assertEqual(c.exception.code, "not-p2pkh")

    def conv_err(self, t, network):
        with self.assertRaises(tex.TexError) as c:
            tex.tex_from_transparent(t, network)
        return c.exception.code

    def test_testnet_p2sh_has_no_tex_form(self):
        t2 = tex.base58check_encode(bytes([0x1C, 0xBA]) + bytes(20))
        self.assertEqual(self.conv_err(t2, "test"), "not-p2pkh")

    def test_unknown_transparent_prefix(self):
        self.assertEqual(self.conv_err(tex.base58check_encode(bytes([0x1C, 0xB9]) + bytes(20)), "main"), "unknown-prefix")

    def test_conversion_follows_the_consumer_network(self):
        tm = tex.p2pkh("test", bytes(20))
        self.assertEqual(self.conv_err(tm, "main"), "wrong-network")
        self.assertTrue(tex.tex_from_transparent(tm, "test").startswith("textest1"))
        self.assertTrue(tex.tex_from_transparent(tm, "regtest").startswith("texregtest1"))
        self.assertEqual(self.conv_err(ZIP320_T1, "test"), "wrong-network")

    def test_regtest_hrp_is_unknown_to_a_mainnet_or_testnet_consumer(self):
        # ZIP 320 names only tex and textest (zcash/zips#1469 dropped Regtest: ZIPs do not specify it). So for a
        # Mainnet or Testnet consumer, texregtest is an unknown HRP, not another network's TEX address.
        s = tex.bech32_encode("texregtest", bytes(range(20)), "bech32m")
        for net in ("main", "test"):
            with self.assertRaises(tex.TexError) as c:
                tex.decode_tex_for(s, net)
            self.assertEqual(c.exception.code, "unknown-hrp")
        self.assertEqual(tex.decode_tex_for(s, "regtest")["network"], "regtest")

    def test_decode_follows_the_consumer_network(self):
        pkh = bytes(range(20))
        textest = tex.bech32_encode("textest", pkh, "bech32m")
        with self.assertRaises(tex.TexError) as c:
            tex.decode_tex_for(textest, "main")
        self.assertEqual(c.exception.code, "wrong-network")
        self.assertEqual(tex.decode_tex_for(textest, "test")["pubkey_hash"], pkh)

    def test_too_short_and_non_ascii(self):
        self.assertEqual(self.err("tex1qqqqq"), "too-short")
        self.assertEqual(self.err(ZIP320_TEX[:-1] + "\u0435"), "invalid-char")


class Vectors(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "vectors.json")) as f:
            self.v = json.load(f)

    def test_file_is_exactly_what_gen_produces(self):
        self.assertEqual(self.v, tex.build_vectors())

    def test_every_case_matches_the_reference_codec(self):
        for case in self.v["cases"]:
            with self.subTest(case["id"]):
                self.assertEqual(tex.run_case(case), case["expect"])

    def test_cover_valid_and_invalid_and_both_directions(self):
        cases = self.v["cases"]
        self.assertGreaterEqual(sum(c["expect"]["valid"] for c in cases), 6)
        self.assertGreaterEqual(sum(not c["expect"]["valid"] for c in cases), 22)
        by_id = {c["id"]: c for c in cases}
        self.assertEqual(by_id["non-zero-padding"]["expect"], {"valid": False, "error": "bad-padding"})
        self.assertEqual(by_id["regtest-tex-on-mainnet"]["expect"], {"valid": False, "error": "unknown-hrp"})
        used = {c["expect"].get("error") for c in cases}
        # Every error category is exercised, except too-long: a TEX string over 90 characters always also has the
        # wrong payload length, so no case can fail for that reason alone (the codec still enforces the limit).
        self.assertEqual(set(self.v["errors"]) - used, {"too-long"})
        self.assertTrue(all(c["consumer_network"] in ("main", "test", "regtest") for c in cases))
        self.assertEqual({c["direction"] for c in cases}, {"decode", "from_transparent", "payment_request"})
        self.assertEqual(len({c["id"] for c in cases}), len(cases))
        self.assertEqual([c["id"] for c in cases if c.get("optional")],
                         ["zip320-key-regtest", "regtest-tm-to-texregtest"])


if __name__ == "__main__":
    unittest.main()


class PaymentRequest(unittest.TestCase):
    """ZIP 321: a memo for an address that does not permit memos makes the whole URI invalid. A TEX address pays
    a transparent P2PKH output, which has no memo field."""

    TEX_T = "textest1s2rt77ggv6q989lr49rkgzmh5slsksa90ej7wz"
    T_ADDR = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"  # ZIP 321 example
    SAPLING = "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez"  # ZIP 321 example
    MEMO = "VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg"  # ZIP 321 example: "This is a simple memo."

    def err(self, uri):
        with self.assertRaises(tex.TexError) as c:
            tex.check_payment_request(uri, "test")
        return c.exception.code

    def test_tex_without_memo_is_valid(self):
        self.assertEqual(tex.check_payment_request(f"zcash:{self.TEX_T}?amount=1", "test"),
                         [{"index": 0, "address": self.TEX_T, "tex": True, "memo": False}])

    def test_memo_for_tex_makes_the_uri_invalid(self):
        self.assertEqual(self.err(f"zcash:{self.TEX_T}?amount=1&memo={self.MEMO}"), "memo-not-allowed")

    def test_memo_for_a_transparent_address_is_invalid_too(self):
        self.assertEqual(self.err(f"zcash:{self.T_ADDR}?amount=1&memo={self.MEMO}"), "memo-not-allowed")

    def test_memo_on_the_shielded_recipient_and_tex_without_memo_is_valid(self):
        r = tex.check_payment_request(
            f"zcash:?address={self.SAPLING}&amount=1&memo={self.MEMO}&address.1={self.TEX_T}&amount.1=2", "test")
        self.assertEqual([(x["index"], x["tex"], x["memo"]) for x in r], [(0, False, True), (1, True, False)])

    def test_memo_for_the_tex_recipient_at_index_1_is_invalid(self):
        self.assertEqual(self.err(
            f"zcash:?address={self.SAPLING}&amount=1&address.1={self.TEX_T}&amount.1=2&memo.1={self.MEMO}"),
            "memo-not-allowed")

    def test_tex_for_the_other_network_is_wrong_network(self):
        self.assertEqual(self.err(f"zcash:{ZIP320_TEX}?amount=1"), "wrong-network")

    def test_vectors_file_has_the_payment_request_cases(self):
        with open(os.path.join(HERE, "vectors.json")) as f:
            cases = [c for c in json.load(f)["cases"] if c["direction"] == "payment_request"]
        self.assertEqual(len(cases), 4)
        for c in cases:
            self.assertEqual(tex.run_case(c), c["expect"], c["id"])


class WhatTheWalletShows(unittest.TestCase):
    """The `ux` field: which of three messages a wallet should show for a decode case (forum t/59440, posts 13-16).
    recognised-tex: it decodes; the wallet pays it or says "recognised, can't pay yet", never "invalid address".
    recognised-other-network: a valid TEX address for the other network; say so, never "invalid address".
    invalid-address: it fails decoding (a changed character, bad checksum...); never show the TEX message."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "vectors.json")) as f:
            cls.by_id = {c["id"]: c for c in json.load(f)["cases"]}

    def test_every_decode_case_has_a_ux_result(self):
        for c in self.by_id.values():
            if c["direction"] == "decode":
                self.assertIn(c.get("ux"), {"recognised-tex", "recognised-other-network", "invalid-address"}, c["id"])

    def test_valid_and_uppercase_tex_are_recognised(self):
        self.assertEqual(self.by_id["zip320-mainnet"]["ux"], "recognised-tex")
        self.assertEqual(self.by_id["uppercase-mainnet"]["ux"], "recognised-tex")

    def test_one_changed_character_is_invalid_not_tex(self):
        self.assertEqual(self.by_id["checksum-typo"]["ux"], "invalid-address")

    def test_a_tex_address_for_the_other_network_is_recognised_as_such(self):
        other = [c for c in self.by_id.values() if c["direction"] == "decode" and c["expect"].get("error") == "wrong-network"]
        self.assertTrue(other)
        for c in other:
            self.assertEqual(c["ux"], "recognised-other-network", c["id"])

    def test_ux_only_on_decode_cases(self):
        for c in self.by_id.values():
            if c["direction"] != "decode":
                self.assertNotIn("ux", c, c["id"])
