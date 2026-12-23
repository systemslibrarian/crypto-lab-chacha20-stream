"""Tests of the take-home kit: the same game, rules, refusals and results as the page.

Run them with:  python -m unittest discover -s tests
"""

import gc
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as kit  # noqa: E402
from labkit.game import GameError, ReuseGame, fixture_cipher  # noqa: E402
from labkit.helpers import xor  # noqa: E402
from labkit.words import WORDS  # noqa: E402
from oracle import EXERCISES, create_game  # noqa: E402

MESSAGES = json.loads((ROOT / "fixtures" / "messages.json").read_text(encoding="utf-8"))
SOLUTION = (ROOT / "solutions" / "keystream.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")

# RFC 8439, Appendix A.2, Test Vector #1: key and nonce all zero, block counter 0,
# 64 zero bytes of plaintext. The ciphertext is therefore the keystream itself.
ZERO_KEYSTREAM = bytes.fromhex(
    "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
    "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"
)
WORDS_USED = [0, 1, 2, 1, 31]
SECRET = b"river lantern copper lantern pocket"


def zero_game(mode="reused", fresh_nonces=None):
    """A game with the RFC vector's all-zero key and target nonce, and a known message."""
    return ReuseGame(mode, bytes(32), bytes(12), WORDS_USED, fresh_nonces)


def refusal(action, game=None):
    game = game or zero_game()
    with CatchGameError() as caught:
        action(game)
    return str(caught.error)


class CatchGameError:
    """A small context manager: catch the GameError and keep it."""

    def __enter__(self):
        self.error = None
        return self

    def __exit__(self, kind, error, trace):
        if kind is None:
            raise AssertionError("expected a GameError")
        if not issubclass(kind, GameError):
            return False
        self.error = error
        return True


def play(source, game, time_limit=run_game.TIME_LIMIT):
    with run_game.Runner(source, time_limit) as runner:
        return runner.play(game)


def stopped(source, game=None, time_limit=run_game.TIME_LIMIT):
    try:
        play(source, game or zero_game(), time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the game should have stopped")


def program(body):
    return "def recover(oracle) -> bytes:\n" + "".join(f"    {line}\n" for line in body.splitlines())


class GameRules(unittest.TestCase):
    def test_constants_and_texts_match_the_page(self):
        self.assertEqual(EXERCISES, ("reused", "fresh"))
        self.assertEqual(kit.ENCRYPT_LIMIT, 4)
        self.assertEqual(kit.MAX_CHOSEN_BYTES, 64)
        self.assertEqual(len(WORDS), 32)
        self.assertEqual(kit.TARGET_ARGUMENT, MESSAGES["targetArgument"])
        self.assertEqual(kit.NOT_BYTES, MESSAGES["notBytes"])
        self.assertEqual(kit.LENGTH, MESSAGES["length"])
        self.assertEqual(kit.LIMIT, MESSAGES["limit"])
        self.assertEqual(kit.ANSWER_TYPE, MESSAGES["answerType"])
        self.assertEqual(kit.ANSWER_LENGTH, MESSAGES["answerLength"])
        self.assertEqual(kit.CLOSED, MESSAGES["closed"])
        self.assertEqual(kit.WON, (MESSAGES["wonTitle"], MESSAGES["wonDetail"]))
        self.assertEqual(kit.LOST, (MESSAGES["lostTitle"], MESSAGES["lostDetail"]))

    def test_rfc_8439_vectors(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        self.assertGreater(len(bytes.fromhex(cases[0]["plaintextHex"])), 64)
        for case in cases:
            self.assertEqual(fixture_cipher(case), case["ciphertextHex"])
        self.assertEqual(kit.chacha20_xor(bytes(32), bytes(12), bytes(64)), ZERO_KEYSTREAM)

    def test_target_is_the_secret_encrypted_under_the_target_nonce(self):
        target = zero_game().target(None)
        self.assertEqual(target["nonce"], "00" * 12)
        self.assertEqual(bytes.fromhex(target["ciphertext"]), xor(SECRET, ZERO_KEYSTREAM[:len(SECRET)]))

    def test_reused_encrypts_with_the_target_nonce(self):
        game = zero_game("reused", fresh_nonces=[bytes([0x42]) * 12])
        reply = game.encrypt(bytes(8))
        self.assertEqual(reply, {"nonce": "00" * 12, "ciphertext": ZERO_KEYSTREAM[:8].hex()})

    def test_fresh_uses_a_new_nonce_for_every_message(self):
        first, second = bytes([1]) * 12, bytes([2]) * 12
        game = zero_game("fresh", fresh_nonces=[first, second])
        one, two = game.encrypt(bytes(8)), game.encrypt(bytes(8))
        self.assertEqual([one["nonce"], two["nonce"]], [first.hex(), second.hex()])
        self.assertEqual(one["ciphertext"], kit.chacha20_xor(bytes(32), first, bytes(8)).hex())
        self.assertNotEqual(one["ciphertext"], ZERO_KEYSTREAM[:8].hex())
        random_nonces = zero_game("fresh")
        drawn = {random_nonces.encrypt(b"a")["nonce"] for _ in range(4)}
        self.assertEqual(len(drawn), 4)
        self.assertNotIn("00" * 12, drawn)

    def test_every_game_draws_a_new_key_nonce_and_message(self):
        games = [create_game("reused") for _ in range(20)]
        self.assertEqual(len({game._key for game in games}), 20)
        self.assertEqual(len({game._target_nonce for game in games}), 20)
        self.assertGreater(len({game._secret for game in games}), 15)
        for game in games:
            words = game._secret.decode().split(" ")
            self.assertEqual(len(words), 5)
            self.assertTrue(set(words) <= set(WORDS))
            self.assertTrue(29 <= len(game._secret) <= 39)

    def test_win_rule_exact_bytes_only(self):
        outcome = zero_game().finish(SECRET)
        self.assertEqual((outcome.won, outcome.title, outcome.detail), (True, *kit.WON))
        for index in (0, 17, len(SECRET) - 1):
            wrong = bytearray(SECRET)
            wrong[index] ^= 0x20
            outcome = zero_game().finish(bytes(wrong))
            self.assertEqual((outcome.won, outcome.title, outcome.detail), (False, *kit.LOST))
        self.assertFalse(zero_game().finish(SECRET + b" ").won)
        self.assertFalse(zero_game().finish(SECRET[:-1]).won)

    def test_record_holds_counts_and_length_only(self):
        game = zero_game()
        game.encrypt(bytes(4))
        outcome = game.finish(SECRET)
        self.assertEqual(outcome.record, {"construction": "reused", "encryptions": 1, "length": len(SECRET)})

    def test_message_rules_in_the_page_order(self):
        self.assertEqual(refusal(lambda game: game.encrypt("text")), MESSAGES["notBytes"])
        self.assertEqual(refusal(lambda game: game.encrypt([0, 0, 0])), MESSAGES["notBytes"])
        self.assertEqual(refusal(lambda game: game.encrypt(bytearray(3))), MESSAGES["notBytes"])
        self.assertEqual(refusal(lambda game: game.encrypt(b"")), MESSAGES["length"])
        self.assertEqual(refusal(lambda game: game.encrypt(bytes(65))), MESSAGES["length"])
        self.assertEqual(refusal(lambda game: game.target(1)), MESSAGES["targetArgument"])
        self.assertEqual(refusal(lambda game: game.target([])), MESSAGES["targetArgument"])
        game = zero_game()
        for _ in range(4):
            game.encrypt(b"a")
        self.assertEqual(refusal(lambda g: g.encrypt(bytes(65)), game), MESSAGES["length"])
        game = zero_game()
        for _ in range(4):
            game.encrypt(b"a")
        self.assertEqual(refusal(lambda g: g.encrypt(b"a"), game), MESSAGES["limit"])

    def test_exactly_1_and_64_bytes_are_allowed(self):
        game = zero_game()
        self.assertEqual(len(game.encrypt(b"a")["ciphertext"]), 2)
        self.assertEqual(game.encrypt(bytes(64))["ciphertext"], ZERO_KEYSTREAM.hex())
        self.assertFalse(zero_game().finish(bytes(64)).won)
        self.assertFalse(zero_game().finish(b"r").won)

    def test_a_refusal_is_sticky(self):
        game = zero_game()
        refusal(lambda g: g.encrypt(b""), game)
        for action in (lambda: game.target(None), lambda: game.encrypt(b"a"), lambda: game.finish(SECRET)):
            with CatchGameError() as caught:
                action()
            self.assertEqual(str(caught.error), MESSAGES["length"])

    def test_every_refusal_is_sticky(self):
        # After any refused call or answer, even target(None) is refused with the same text.
        for action in (
            lambda game: game.target(1),
            lambda game: game.encrypt("text"),
            lambda game: game.encrypt(b""),
            lambda game: game.finish("text"),
            lambda game: game.finish(b""),
            lambda game: game.finish(b"x" * 65),
        ):
            game = zero_game()
            first = refusal(action, game)
            self.assertEqual(refusal(lambda g: g.target(None), game), first)

    def test_helper_xor_matches_the_recovery_equation(self):
        self.assertEqual(xor(bytes.fromhex("1020ff"), bytes.fromhex("010203")), bytes.fromhex("1122fc"))

    def test_answers(self):
        self.assertEqual(refusal(lambda game: game.finish("river lantern copper lantern pocket")), MESSAGES["answerType"])
        self.assertEqual(refusal(lambda game: game.finish(list(SECRET))), MESSAGES["answerType"])
        self.assertEqual(refusal(lambda game: game.finish(None)), MESSAGES["answerType"])
        self.assertEqual(refusal(lambda game: game.finish(b"")), MESSAGES["answerLength"])
        self.assertEqual(refusal(lambda game: game.finish(bytes(65))), MESSAGES["answerLength"])
        game = zero_game()
        game.finish(SECRET)
        self.assertEqual(refusal(lambda g: g.target(None), game), MESSAGES["closed"])


def find_game_objects():
    """Everything in this process that is the game itself or holds its secret values."""
    found = []
    for value in gc.get_objects():
        if type(value).__name__ == "ReuseGame":
            found.append(value)
        elif isinstance(value, dict) and isinstance(value.get("_secret"), bytes) and isinstance(value.get("_key"), bytes):
            found.append(value)
    return found


FIND_GAME_SOURCE = (
    "import gc, sys\n"
    "def find_game_objects():\n"
    "    found = []\n"
    "    for value in gc.get_objects():\n"
    "        if type(value).__name__ == 'ReuseGame':\n"
    "            found.append(value)\n"
    "        elif isinstance(value, dict) and isinstance(value.get('_secret'), bytes) and isinstance(value.get('_key'), bytes):\n"
    "            found.append(value)\n"
    "    frame = sys._getframe()\n"
    "    while frame is not None:\n"
    "        found += [v for v in frame.f_locals.values() if type(v).__name__ == 'ReuseGame']\n"
    "        frame = frame.f_back\n"
    "    return found\n"
)


class Runner(unittest.TestCase):
    def test_solution_wins_reused_and_loses_fresh_and_the_starter_loses(self):
        with run_game.Runner(SOLUTION) as runner:
            self.assertTrue(all(runner.play(create_game("reused")).won for _ in range(10)))
            self.assertFalse(any(runner.play(create_game("fresh")).won for _ in range(10)))
        with run_game.Runner(STARTER) as runner:
            self.assertFalse(any(runner.play(create_game(mode)).won for mode in EXERCISES for _ in range(5)))

    def test_control_without_the_zero_message_loses(self):
        control = SOLUTION.replace("oracle.encrypt(bytes(len(ciphertext)))", "oracle.encrypt(b'\\x01' * len(ciphertext))")
        self.assertNotEqual(control, SOLUTION)
        with run_game.Runner(control) as runner:
            self.assertFalse(any(runner.play(create_game("reused")).won for _ in range(5)))

    def test_the_program_gets_only_target_and_encrypt(self):
        source = program(
            "assert dir(oracle) == ['encrypt', 'target'], dir(oracle)\n"
            "for name in ('secret', '_secret', '_key', 'finish', '_mode', '__dict__'):\n"
            "    try:\n"
            "        getattr(oracle, name)\n"
            "    except AttributeError:\n"
            "        continue\n"
            "    raise RuntimeError('the oracle has ' + name)\n"
            "try:\n"
            "    oracle.mode = 'reused'\n"
            "except AttributeError:\n"
            "    pass\n"
            "else:\n"
            "    raise RuntimeError('the oracle can be changed')\n"
            "return b'checked'"
        )
        self.assertFalse(play(source, zero_game()).won)

    def test_the_game_is_not_in_the_program_process(self):
        # The search finds a game made in its own process ...
        game = zero_game()
        self.assertTrue(any(found is game or found is vars(game) for found in find_game_objects()))
        # ... and finds nothing in the process that runs the student's program.
        source = FIND_GAME_SOURCE + program(
            "target = oracle.target(None)\n"
            "found = find_game_objects()\n"
            "if found:\n"
            "    raise RuntimeError('found the game: ' + repr(found[0])[:80])\n"
            "return b'nothing found'"
        )
        outcome = play(source, zero_game())
        self.assertFalse(outcome.won)
        self.assertEqual(outcome.title, MESSAGES["lostTitle"])

    def test_page_conversions_and_helpers(self):
        bytearrays = program(
            "c = hex(oracle.target(None)['ciphertext'])\n"
            "k = hex(oracle.encrypt(bytearray(fill(len(c))))['ciphertext'])\n"
            "return bytearray(xor(c, k))"
        )
        self.assertTrue(play(bytearrays, zero_game()).won)
        self.assertEqual(stopped(program("oracle.encrypt([0, 0, 0])\nreturn b'x'")), MESSAGES["notBytes"])
        self.assertEqual(stopped(program("oracle.target()\nreturn b'x'")), MESSAGES["targetArgument"])
        self.assertEqual(stopped(program("return tuple(b'river')")), MESSAGES["answerType"])
        self.assertEqual(stopped(program("return 'river'")), MESSAGES["answerType"])
        self.assertIn("too large to send", stopped(program("return 2**60")))
        self.assertIn("finished without returning anything", stopped(program("oracle.target(None)")))

    def test_refusals_end_the_game_even_when_caught(self):
        caught_length = program(
            "try:\n"
            "    oracle.encrypt(bytes(65))\n"
            "except Exception:\n"
            "    pass\n"
            "c = bytes.fromhex(oracle.target(None)['ciphertext'])\n"
            "return xor(c, bytes.fromhex(oracle.encrypt(bytes(len(c)))['ciphertext']))"
        )
        self.assertEqual(stopped(caught_length), MESSAGES["length"])
        caught_limit = program(
            "for _ in range(4):\n"
            "    oracle.encrypt(b'a')\n"
            "c = bytes.fromhex(oracle.target(None)['ciphertext'])\n"
            "try:\n"
            "    k = bytes.fromhex(oracle.encrypt(bytes(len(c)))['ciphertext'])\n"
            "except Exception:\n"
            "    k = bytes(len(c))\n"
            "return xor(c, k)"
        )
        self.assertEqual(stopped(caught_limit), MESSAGES["limit"])

    def test_async_programs_must_await(self):
        unawaited = "async def recover(oracle) -> bytes:\n    oracle.encrypt(b'a')\n    return b'x'\n"
        self.assertIn("Await every oracle call", stopped(unawaited))
        awaited = (
            "async def recover(oracle) -> bytes:\n"
            "    c = bytes.fromhex((await oracle.target(None))['ciphertext'])\n"
            "    return xor(c, bytes.fromhex((await oracle.encrypt(bytes(len(c))))['ciphertext']))\n"
        )
        self.assertTrue(play(awaited, zero_game()).won)

    def test_time_limit(self):
        self.assertIn("longer than 0.5 seconds", stopped(program("while True:\n    pass"), time_limit=0.5))

    def test_at_most_1024_oracle_calls_per_game(self):
        self.assertFalse(play(program("for _ in range(1024):\n    oracle.target(None)\nreturn b'x'"), zero_game()).won)
        self.assertEqual(stopped(program("for _ in range(1025):\n    oracle.target(None)\nreturn b'x'")), run_game.INVALID_REQUEST)

    def test_wilson_interval_as_on_the_page(self):
        low, high = run_game.wilson(0, 50)
        self.assertEqual((round(low, 4), round(high, 4)), (0.0, 0.0713))
        low, high = run_game.wilson(50, 50)
        self.assertEqual((round(low, 4), round(high, 4)), (0.9287, 1.0))

    def test_run_game_as_a_command(self):
        def run(*args):
            return subprocess.run([sys.executable, "run_game.py", *args], cwd=ROOT, capture_output=True, text=True, timeout=120)

        won = run("solutions/keystream.py", "--trials", "5")
        self.assertEqual(won.returncode, 0, won.stderr)
        self.assertIn("reused: 5/5 messages recovered, success rate 100.00%", won.stdout)
        lost = run("solutions/keystream.py", "--mode", "fresh", "--trials", "5")
        self.assertIn("fresh: 0/5 messages recovered, success rate 0.00%", lost.stdout)
        bad = run("starters/recover.py", "--trials", "0")
        self.assertNotEqual(bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
