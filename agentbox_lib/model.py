"""The "model" is anything with next_turn(history) -> turn or None.

A turn is {"text": str} or {"tool_call": {"name": str, "args": dict}}.
ScriptedModel ignores history. A real LLM adapter would turn `history`
(earlier turns and tool results) into API messages and map the reply back
to the same turn shape; the runtime and policy layer would not change.
"""


class ScriptedModel:
    def __init__(self, script):
        self._turns = iter(script)

    def next_turn(self, history):
        return next(self._turns, None)
