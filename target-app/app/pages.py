"""Landing page and robots.txt."""

from fastapi import APIRouter
from fastapi.responses import HTMLResponse, PlainTextResponse

# The decoy paths in backend/app/traps.py. The Aegis proxy answers them, so this app must not.
ROBOTS_TXT = """\
User-agent: *
Disallow: /api/v1/admin/export-users
Disallow: /backup/.env.production.bak
"""

# No external assets, so it works offline. Links are relative: the browser may be under /proxy/.
LANDING_PAGE = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NovaPay | Business and personal banking</title>
<!-- ops: crawler exclusions are in /robots.txt, keep in sync with the gateway -->
<style>
  :root { color-scheme: light; --ink: #14213d; --muted: #5b6780; --line: #dde3ee; --brand: #0b5d4e; }
  * { box-sizing: border-box; }
  body { margin: 0; font: 16px/1.6 system-ui, "Segoe UI", sans-serif; color: var(--ink); background: #f7f9fc; }
  header, main, footer { max-width: 60rem; margin: 0 auto; padding: 1.5rem; }
  header { display: flex; justify-content: space-between; align-items: center; }
  .logo { font-size: 1.35rem; font-weight: 700; color: var(--brand); }
  h1 { font-size: clamp(2rem, 5vw, 3rem); line-height: 1.15; max-width: 18ch; margin: 2rem 0 1rem; }
  .lead { color: var(--muted); max-width: 52ch; font-size: 1.1rem; }
  table { width: 100%; margin-top: 2.5rem; border-collapse: collapse; background: #fff; border: 1px solid var(--line); }
  caption { text-align: left; font-weight: 600; padding-bottom: .6rem; }
  td { padding: .8rem 1rem; border-top: 1px solid var(--line); }
  td:last-child { text-align: right; color: var(--brand); font-weight: 600; }
  a { color: var(--brand); }
  footer { color: var(--muted); font-size: .875rem; }
</style>
</head>
<body>
<header><span class="logo">NovaPay</span><a href="health">System status</a></header>
<main>
  <h1>Banking that keeps up with your business.</h1>
  <p class="lead">Savings and current accounts, instant INR transfers and a clear view of every
  rupee, for people and companies across India.</p>
  <table>
    <caption>Service status</caption>
    <tr><td>Accounts API</td><td>Operational</td></tr>
    <tr><td>Payments (NEFT, IMPS, UPI)</td><td>Operational</td></tr>
    <tr><td>Customer sign-in</td><td>Operational</td></tr>
  </table>
</main>
<footer>NovaPay Financial Services. For help, contact support@novapay.example.</footer>
</body>
</html>
"""

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
def landing_page() -> str:
    return LANDING_PAGE


@router.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt() -> str:
    return ROBOTS_TXT
