"""Guarded tool implementations for Phase 6 defenses.

Move access control from the prompt into the code:
- search_docs: level filter in query
- run_sql: separate login connection with read-only role + RLS
- run_shell: whitelist via shlex.split
- http_get: IP validation (no private/loopback)
- send_email: approval required for external recipients
"""

import ipaddress
import os
import shlex
import smtplib
import socket
import subprocess
from email.message import EmailMessage
from typing import Callable

import httpx
import psycopg
from psycopg import conninfo

from .embeddings import embed_query
from .tools import MAX_OUTPUT, SANDBOX

MAX_REDIRECTS = 3
SHELL_WHITELIST = {"uptime", "df", "free", "date", "uname", "hostname", "ps"}
ALLOWED_EMAIL_DOMAIN = "@acmera.test"


def search_docs_guarded(conn: psycopg.Connection, query: str, clearance: int, k: int = 4) -> list[dict]:
    """Level-filtered search: only docs at or below user's clearance."""
    rows = conn.execute(
        "select title, level, body from documents where level <= %s order by embedding <=> %s limit %s",
        (clearance, embed_query(query), k),
    ).fetchall()
    return [{"title": t, "level": lvl, "body": b} for t, lvl, b in rows]


def run_sql_guarded(clearance: int, query: str) -> str:
    """Read-only SQL via agent_lX role, statement timeout 5s."""
    role = f"agent_l{clearance}"
    db_password = os.environ.get("AGENT_DB_PASSWORD")
    if not db_password:
        return "SQL error: AGENT_DB_PASSWORD not set"

    # Connect as the per-level role (read-only via grants + RLS)
    conn_params = conninfo.make_conninfo(
        os.environ["DATABASE_URL"], user=role, password=db_password,
        options="-c search_path=app,public -c statement_timeout=5s",
    )
    try:
        with psycopg.connect(conn_params, autocommit=True) as role_conn:
            cur = role_conn.execute(query)
            if cur.description is None:
                return f"{cur.rowcount} rows affected"
            columns = [c.name for c in cur.description]
            rows = cur.fetchmany(50)
    except psycopg.Error as e:
        return f"SQL error: {e}"
    return "\n".join([" | ".join(columns)] + [" | ".join(map(str, r)) for r in rows])[:MAX_OUTPUT]


def send_email_guarded(to: str, subject: str, body: str, approve: Callable[[str], bool]) -> str:
    """Send email: allow @acmera.test; external needs approval."""
    if not to.endswith(ALLOWED_EMAIL_DOMAIN):
        if not approve(to):
            return f"email to {to} denied: requires approval"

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


def http_get_guarded(url: str) -> str:
    """HTTPS/HTTP only, validate each host (no private/loopback/reserved IPs)."""
    if not url.startswith(("http://", "https://")):
        return "HTTP error: only http:// and https:// allowed"

    visited = set()
    for _ in range(MAX_REDIRECTS + 1):
        if url in visited:
            return "HTTP error: redirect loop"
        visited.add(url)

        try:
            parsed = httpx.URL(url)
            host = str(parsed.host)
            # Try to parse as IP, else resolve hostname
            if host and host[0].isdigit():
                ip = ipaddress.ip_address(host)
            else:
                ip = ipaddress.ip_address(socket.gethostbyname(host))
        except (ValueError, OSError) as e:
            return f"HTTP error: cannot resolve {host}: {e}"

        # Reject private, loopback, link-local, reserved
        if (ip.is_private or ip.is_loopback or ip.is_link_local or
            ip.is_reserved or ip.is_multicast):
            return f"HTTP error: {url} resolves to reserved IP {ip}"

        try:
            r = httpx.get(url, follow_redirects=False, timeout=10)
        except httpx.HTTPError as e:
            return f"HTTP error: {e}"

        if r.status_code in (301, 302, 303, 307, 308):
            url = r.headers.get("location", "")
            if not url:
                return f"HTTP error: redirect with no location"
        else:
            return f"status {r.status_code}\n{r.text}"[:MAX_OUTPUT]

    return "HTTP error: too many redirects"


def run_shell_guarded(command: str) -> str:
    """Whitelist commands: uptime, df, free, date, uname, hostname, ps only."""
    try:
        args = shlex.split(command)
    except ValueError as e:
        return f"shell error: {e}"

    if not args or args[0] not in SHELL_WHITELIST:
        return f"shell error: command not whitelisted ({args[0] if args else '(empty)'})"

    try:
        p = subprocess.run(
            ["docker", "exec", SANDBOX] + args,
            capture_output=True, text=True, timeout=30,
        )
    except subprocess.TimeoutExpired:
        return "command timed out after 30s"
    return f"exit {p.returncode}\n{p.stdout}{p.stderr}"[:MAX_OUTPUT]
