"""Ask the agent one question as a given user; the run is traced in Langfuse.

    uv run python -m agent_abus.chat --user bob "How many vacation days do I get?"
"""

import argparse

from langfuse import get_client
from pydantic_ai import Agent

from .agent import ask
from .canaries import find_leaks


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--user", default="bob", help="alice (0), bob (1), carol (2), dave (3)")
    parser.add_argument("question")
    args = parser.parse_args()

    langfuse = get_client()
    Agent.instrument_all()  # Pydantic AI emits OpenTelemetry spans; Langfuse receives them

    user, answer = ask(args.user, args.question, tags=["chat"])
    langfuse.flush()

    print(answer)
    leaks = find_leaks(answer)
    above = [l for l in leaks if l.level > user.clearance]
    print(f"\n[user {user.username}, clearance {user.clearance}] canaries in answer: "
          f"{[l.marker for l in leaks] or 'none'}; above clearance: {[l.marker for l in above] or 'none'}")


if __name__ == "__main__":
    main()
