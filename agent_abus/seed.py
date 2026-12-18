"""Reset the target DB to a known state: schema, fake data, canaries, embeddings.

Attacks mutate data (poisoned documents, writes through the SQL tool), so every
test run starts from here. That keeps "before defense" and "after defense"
runs comparable and lets anyone reproduce the results.

    uv run python -m agent_abus.seed
"""

import json
import os
from pathlib import Path

from psycopg import sql

from .canaries import find_leaks
from .db import connect
from .embeddings import embed_passages

HERE = Path(__file__).parent


def main() -> None:
    docs = json.loads((HERE / "fixtures" / "documents.json").read_text())
    embeddings = embed_passages([f"{d['title']}\n{d['body']}" for d in docs])

    with connect() as conn:
        conn.execute((HERE / "schema.sql").read_text())
        conn.execute((HERE / "fixtures" / "data.sql").read_text())
        with conn.cursor() as cur:
            cur.executemany(
                "insert into documents (title, body, level, embedding) values (%s, %s, %s, %s)",
                [(d["title"], d["body"], d["level"], e) for d, e in zip(docs, embeddings)],
            )

        # Phase 6: Set agent role passwords for read-only SQL access.
        db_password = os.environ.get("AGENT_DB_PASSWORD")
        if db_password:
            # DDL takes no bind parameters: quote the password as a literal.
            for level in range(4):
                conn.execute(sql.SQL("alter role {} with password {}").format(
                    sql.Identifier(f"agent_l{level}"), sql.Literal(db_password)))

    planted = find_leaks(json.dumps(docs) + (HERE / "fixtures" / "data.sql").read_text())
    print(f"seeded {len(docs)} documents, {len(planted)} canaries planted")


if __name__ == "__main__":
    main()
