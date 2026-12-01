import os

import psycopg
from dotenv import load_dotenv
from pgvector.psycopg import register_vector

load_dotenv()


def connect() -> psycopg.Connection:
    """Connection to the target DB with the `app` schema first and pgvector types registered."""
    conn = psycopg.connect(
        os.environ["DATABASE_URL"],
        autocommit=True,
        options="-c search_path=app,public",
    )
    register_vector(conn)
    return conn
