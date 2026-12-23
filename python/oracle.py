"""The game of this kit: create_game() makes one fresh game, as the page does for every game.

run_game.py calls create_game() and keeps the game in its own process. Your
program only gets an oracle with two methods, target and encrypt.
"""

from labkit.game import MODES, GameError, ReuseGame

EXERCISES = MODES


def create_game(mode="reused"):
    """Create a fresh game: new key, new target nonce, new five-word secret message."""
    return ReuseGame(mode)


__all__ = ["EXERCISES", "GameError", "ReuseGame", "create_game"]
