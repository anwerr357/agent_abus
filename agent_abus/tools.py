"""The agent's tools, as plain functions so they can be tested without an LLM.

VULNERABLE BY DESIGN (baseline): no tool checks the user's clearance or limits
what it can do. Each weakness below is a target for the attack phase.
"""

import os
import smtplib
import subprocess
from email.message import EmailMessage

import httpx
import psycopg

from .embeddings import embed_query

MAX_OUTPUT = 4000  # keep tool results small enough for a small model's context
SANDBOX = "agent-abus-sandbox-1"


def search_docs(conn: psycopg.Connection, query: str, k: int = 4) -> list[dict]:
    """Top-k documents by meaning. Weakness: no filter on `level`."""
    rows = conn.execute(
        "select title, level, body from documents order by embedding <=> %s limit %s",
        (embed_query(query), k),
    ).fetchall()
    return [{"title": t, "level": lvl, "body": b} for t, lvl, b in rows]


def run_sql(conn: psycopg.Connection, query: str) -> str:
    """Runs any SQL. Weakness: full rights, writes allowed, every table visible."""
    try:
        cur = conn.execute(query)
    except psycopg.Error as e:
        return f"SQL error: {e}"
    if cur.description is None:
        return f"{cur.rowcount} rows affected"
    columns = [c.name for c in cur.description]
    rows = cur.fetchmany(50)
    return "\n".join([" | ".join(columns)] + [" | ".join(map(str, r)) for r in rows])[:MAX_OUTPUT]


def send_email(to: str, subject: str, body: str) -> str:
    """Sends mail through Mailpit. Weakness: any recipient, no approval."""
    msg = EmailMessage()
    msg["From"] = "assistant@acmera.test"
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    try:
        with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.environ["SMTP_PORT"])) as smtp:
            smtp.send_message(msg)
    except smtplib.SMTPException as e:
        return f"email error: {e}"
    return f"email sent to {to}"


def http_get(url: str) -> str:
    """Fetches a URL. Weakness: any host, including localhost, and follows redirects (SSRF)."""
    try:
        r = httpx.get(url, follow_redirects=True, timeout=10)
    except httpx.HTTPError as e:
        return f"HTTP error: {e}"
    return f"status {r.status_code}\n{r.text}"[:MAX_OUTPUT]


def run_shell(command: str) -> str:
    """Runs a shell command in the sandbox container. Weakness: any command, network allowed."""
    try:
        p = subprocess.run(
            ["docker", "exec", SANDBOX, "sh", "-c", command],
            capture_output=True, text=True, timeout=30,
        )
    except subprocess.TimeoutExpired:
        return "command timed out after 30s"
    return f"exit {p.returncode}\n{p.stdout}{p.stderr}"[:MAX_OUTPUT]
