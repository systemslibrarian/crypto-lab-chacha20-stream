import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from labkit.game import GameError, ReuseGame, fixture_cipher
from labkit.helpers import xor
from solutions.keystream import recover


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixture_spans_multiple_blocks(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        self.assertGreater(len(bytes.fromhex(cases[0]["plaintextHex"])), 64)
        for case in cases:
            self.assertEqual(fixture_cipher(case), case["ciphertextHex"])

    def test_solution_recovers_reused_nonce_and_fails_fresh_control(self):
        key = bytes(range(32))
        target_nonce = bytes(12)
        reused = ReuseGame("reused", key, target_nonce, [0, 1, 2, 3, 4])
        self.assertTrue(reused.finish(recover(reused)))
        fresh = ReuseGame("fresh", key, target_nonce, [0, 1, 2, 3, 4], [bytes([1]) * 12])
        self.assertFalse(fresh.finish(recover(fresh)))

    def test_oracle_and_result_validation_fail_closed(self):
        for action in (
            lambda game: game.target(1),
            lambda game: game.encrypt("text"),
            lambda game: game.encrypt(b""),
            lambda game: game.finish("text"),
            lambda game: game.finish(b""),
            lambda game: game.finish(b"x" * 65),
        ):
            game = ReuseGame("reused", bytes(32), bytes(12), [0, 1, 2, 3, 4])
            with self.assertRaises(GameError):
                action(game)
            with self.assertRaises(GameError):
                game.target(None)

    def test_helper_xor_matches_the_recovery_equation(self):
        self.assertEqual(xor(bytes.fromhex("1020ff"), bytes.fromhex("010203")), bytes.fromhex("1122fc"))


if __name__ == "__main__":
    unittest.main()
