"""Create a fresh native recovery game."""

from labkit.game import ReuseGame


def create_game(mode="reused"):
    return ReuseGame(mode)
