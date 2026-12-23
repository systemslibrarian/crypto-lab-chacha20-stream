#!/usr/bin/env python3
"""Play the ChaCha20 Stream Challenge on your own computer and count the wins.

    python run_game.py starters/recover.py
    python run_game.py solutions/keystream.py --trials 200
    python run_game.py solutions/keystream.py --mode fresh

--mode reused (the default) is the page's "Reused nonce: the same key and nonce for every message".
--mode fresh is the page's "Fixed: a new random nonce for every message".

As on the page, your program runs in a separate Python process. It gets an
`oracle` with two methods, target and encrypt, and nothing else: the key, the
nonces and the secret message stay in this process. Each game may take at most
4 seconds. The first broken rule ends the game and the whole batch, even when
your program catches the error, and it is never counted as a loss.
"""

import argparse
import json
import math
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TIME_LIMIT = 4.0          # seconds per game, as on the page
START_LIMIT = 60.0        # seconds for the separate Python process to start
MAX_TRIALS = 10_000
MAX_REQUESTS = 1_024      # oracle calls per game, as on the page
METHODS = ("target", "encrypt")
ENTRY_POINTS = ("adversary", "forge", "recover", "predict", "build_input", "attack")
INVALID_REQUEST = "The Python runner sent an invalid oracle request."


# ─── the separate process that runs your program ────────────────────────────

def child_main():
    """Run student programs, one game at a time, and talk to the game only through JSON lines."""
    import asyncio
    import inspect
    import io
    import traceback

    from labkit import helpers

    # Protocol lines use copies of the original stdin and stdout. Your print() goes to the
    # terminal (stderr), and input() reads nothing.
    link_in = os.fdopen(os.dup(0), "r", encoding="utf-8")
    link_out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    sys.stdin = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    sys.stdout = sys.stderr

    def send(message):
        link_out.write(json.dumps(message) + "\n")
        link_out.flush()

    def receive():
        line = link_in.readline()
        if not line:
            raise SystemExit(0)
        return json.loads(line)

    safe_int = 2**53 - 1
    filename = "<your program>"

    class StudentError(Exception):
        """An error whose message is already written for the student."""

    def encode(value, depth=0):
        """The page's conversion: plain values only, bytes as hex."""
        if depth > 8:
            raise StudentError("Your result is nested too deeply (more than 8 levels).")
        if value is None or isinstance(value, (bool, str)):
            return value if value is None or type(value) is bool else str(value)
        if isinstance(value, int):
            if abs(value) > safe_int:
                raise StudentError(f"The number {value} is too large to send; send bytes instead, e.g. value.to_bytes(16, 'big').")
            return int(value)
        if isinstance(value, float):
            if value != value or value in (float("inf"), float("-inf")):
                raise StudentError("Numbers sent to the lab must be finite.")
            return float(value)
        if isinstance(value, (bytes, bytearray, memoryview)):
            return {"__bytes__": bytes(value).hex()}
        if isinstance(value, (list, tuple)):
            return [encode(item, depth + 1) for item in value]
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                if not isinstance(key, str) or key == "__bytes__":
                    raise StudentError(f"Dictionary keys must be plain strings, such as 'message' and 'tag'; got {key!r}.")
                out[str(key)] = encode(item, depth + 1)
            return out
        if inspect.isawaitable(value):
            raise StudentError("You passed or returned a coroutine. Oracle calls must be awaited: y = await oracle.f(m).")
        raise StudentError(f"The lab cannot send a value of type {type(value).__name__}. Use bytes, int, str, list or dict.")

    def describe(error):
        if isinstance(error, StudentError):
            return str(error)[:500]
        line = None
        if isinstance(error, SyntaxError) and error.filename == filename:
            line = error.lineno
        else:
            for frame in reversed(traceback.extract_tb(error.__traceback__)):
                if frame.filename == filename:
                    line = frame.lineno
                    break
        text = f"{type(error).__name__}: {error}"
        return (f"Line {line}: {text}" if line is not None else text)[:500]

    def play_one(source):
        failures = []
        pending = set()

        def query(name, argument):
            try:
                send({"type": "query", "method": name, "argument": encode(argument)})
                reply = receive()
            except BaseException as error:
                failures.append(error)
                raise
            return decode(reply["value"])

        class Oracle:
            """Your view of the game: two methods, target and encrypt, and nothing else."""

            __slots__ = ()

            def __getattr__(self, name):
                if name not in METHODS:
                    raise AttributeError(f"The oracle has no method {name!r}. This game offers: {', '.join(METHODS)}.")
                return lambda *args: query(name, args[0] if len(args) == 1 else list(args))

            def __setattr__(self, name, value):
                raise AttributeError("The oracle is read-only.")

            def __dir__(self):
                return list(METHODS)

            def __repr__(self):
                return f"<oracle: {', '.join(METHODS)}>"

        class AsyncOracle(Oracle):
            __slots__ = ()

            def __getattr__(self, name):
                method = Oracle.__getattr__(self, name)

                def call(*args):
                    async def complete():
                        try:
                            return method(*args)
                        finally:
                            pending.discard(awaitable)

                    awaitable = complete()
                    pending.add(awaitable)
                    return awaitable

                return call

        try:
            namespace = {"__name__": "__student__"}
            namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
            exec(compile(source, filename, "exec"), namespace)
            entry = next((name for name in ENTRY_POINTS if callable(namespace.get(name))), None)
            if entry is None:
                raise StudentError("Define the exercise's entry point, def recover(oracle) -> bytes:, at the top level of your program.")
            program = namespace[entry]
            asynchronous = inspect.iscoroutinefunction(program)
            oracle = AsyncOracle() if asynchronous else Oracle()
            namespace["oracle"] = oracle
            result = program() if entry == "build_input" and not inspect.signature(program).parameters else program(oracle)
            if inspect.isawaitable(result):
                async def wait(awaitable):
                    return await awaitable
                result = asyncio.run(wait(result))
            if failures:
                raise failures[0]
            if pending:
                raise StudentError("Await every oracle call before returning your result.")
            if result is None:
                raise StudentError(f"{entry}(oracle) finished without returning anything. End it with return and the secret message as bytes.")
            return {"type": "done", "ok": True, "result": encode(result)}
        except BaseException as error:  # SystemExit and KeyboardInterrupt end the game too
            return {"type": "done", "ok": False, "message": describe(error)}
        finally:
            for awaitable in tuple(pending):
                if inspect.getcoroutinestate(awaitable) == inspect.CORO_CREATED:
                    awaitable.close()

    send({"type": "ready"})
    while True:
        message = receive()
        if message.get("type") != "run":
            return
        send(play_one(message["source"]))


# ─── both processes: the page's wire format ─────────────────────────────────

def decode(value):
    """JSON wire value -> plain Python: bytes travel as {"__bytes__": hex}."""
    if isinstance(value, list):
        return [decode(item) for item in value]
    if isinstance(value, dict):
        if set(value) == {"__bytes__"} and isinstance(value["__bytes__"], str):
            return bytes.fromhex(value["__bytes__"])
        return {key: decode(item) for key, item in value.items()}
    return value


def wire(value):
    """Plain Python reply -> JSON wire value."""
    if isinstance(value, bytes):
        return {"__bytes__": value.hex()}
    if isinstance(value, dict):
        return {key: wire(item) for key, item in value.items()}
    if isinstance(value, list):
        return [wire(item) for item in value]
    return value


# ─── this process: it holds every game ──────────────────────────────────────

class GameStopped(Exception):
    """A game ended as an error. The batch stops, and the game is not counted as a loss."""


class Runner:
    """One separate Python process for a batch, as the page keeps one Python worker."""

    def __init__(self, source, time_limit=TIME_LIMIT):
        self.source = source
        self.time_limit = time_limit
        self.process = subprocess.Popen(
            [sys.executable, str(HERE / "run_game.py"), "--child"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=str(HERE),
            text=True, encoding="utf-8", bufsize=1,
        )
        self.lines = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        if self._next(START_LIMIT, "Python did not start").get("type") != "ready":
            raise GameStopped("The separate Python process did not start correctly.")

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _next(self, seconds, late):
        try:
            line = self.lines.get(timeout=max(0.0, seconds))
        except queue.Empty:
            self.close()
            raise GameStopped(late) from None
        if line is None:
            self.close()
            raise GameStopped("Your program ended its Python process. Return the secret message instead.")
        try:
            message = json.loads(line)
        except ValueError:
            self.close()
            raise GameStopped(INVALID_REQUEST) from None
        if not isinstance(message, dict):
            self.close()
            raise GameStopped(INVALID_REQUEST)
        return message

    def _send(self, message):
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def play(self, game):
        """Run the program once against `game` and return the game's Outcome."""
        deadline = time.monotonic() + self.time_limit
        late = f"Your program took longer than {self.time_limit:g} seconds in one game. The Python process was stopped."
        requests = 0
        self._send({"type": "run", "source": self.source})
        while True:
            message = self._next(deadline - time.monotonic(), late)
            kind = message.get("type")
            if kind == "query":
                requests += 1
                method = message.get("method")
                if requests > MAX_REQUESTS or method not in METHODS:
                    self.close()
                    raise GameStopped(INVALID_REQUEST)
                try:
                    reply = getattr(game, method)(decode(message.get("argument")))
                except Exception as error:  # the game is over at the first broken rule
                    self.close()
                    raise GameStopped(str(error)) from None
                self._send({"type": "reply", "value": wire(reply)})
            elif kind == "done":
                if not message.get("ok"):
                    self.close()
                    raise GameStopped(str(message.get("message", "Your program failed.")))
                try:
                    return game.finish(decode(message.get("result")))
                except Exception as error:
                    self.close()
                    raise GameStopped(str(error)) from None
            else:
                self.close()
                raise GameStopped(INVALID_REQUEST)

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        self.reader.join(timeout=5)
        for stream in (self.process.stdin, self.process.stdout):
            try:
                stream.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def wilson(wins, trials):
    """The 95% Wilson interval for the success rate, as on the page."""
    z = 1.959963984540054
    rate = wins / trials
    scale = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return max(0.0, center - radius), min(1.0, center + radius)


def summary(mode, outcomes):
    """The page's numbers for one complete batch, as lines of text."""
    trials = len(outcomes)
    wins = sum(outcome.won for outcome in outcomes)
    low, high = wilson(wins, trials)
    return [
        f"{mode}: {wins}/{trials} messages recovered, success rate {100 * wins / trials:.2f}%",
        f"Wilson 95% interval for success: {100 * low:.2f}% to {100 * high:.2f}%",
        "Every game used a new key, target nonce and five-word message. A sample is not a proof.",
    ]


def main(argv=None):
    import oracle as lab

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program", type=Path, help="the Python file with def recover(oracle) -> bytes:")
    parser.add_argument("--mode", choices=lab.EXERCISES, default="reused",
                        help="reused (default): one nonce for everything; fresh: a new nonce for every message")
    parser.add_argument("--trials", type=int, default=50, help="how many fresh games to play (default 50)")
    args = parser.parse_args(argv)
    if not 1 <= args.trials <= MAX_TRIALS:
        parser.error(f"--trials must be from 1 to {MAX_TRIALS}")
    source = args.program.read_text(encoding="utf-8")

    outcomes = []
    try:
        with Runner(source) as runner:
            for number in range(1, args.trials + 1):
                outcome = runner.play(lab.create_game(args.mode))
                outcomes.append(outcome)
                if args.trials <= 20:
                    print(f"game {number}: {'WIN ' if outcome.won else 'loss'}  {outcome.title}. {outcome.detail}")
    except GameStopped as stop:
        print(f"game {len(outcomes) + 1} stopped: {stop}")
        print(f"The batch stops here, as on the page: {len(outcomes)} games were completed, and a broken rule is never counted as a loss.")
        return 1
    for line in summary(args.mode, outcomes):
        print(line)
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--child"]:
        child_main()
    else:
        sys.exit(main())
