# Red Team (owner: Ray)

- `scripts/`: the fixed local demo verification scripts.
- `mitre_mapping.json`: MITRE ATT&CK technique IDs for seeded demo fixtures.

Run scripts against your own local stack only.

## Normal customer baseline

Run this before any trap scenario, with the local backend and NovaPay services
already healthy. Only the loopback Aegis proxy at port 8000 is used. No
payments, arbitrary accounts, or external hosts are involved. This logs in
with a seeded synthetic demo customer, reads the profile, active accounts,
and recent transactions, and logs out. No passwords or account contents are
printed.

From the repository root, run with the project's active Python environment:

    python redteam/scripts/customer_baseline.py

It prompts for the seeded demo password, or accepts it via the process-local
AEGIS_DEMO_PASSWORD environment variable. Use --username for a different
seeded demo account. Do not use real account credentials.

Run on an idle stack: the script compares SOC event IDs before and after.
Zero new alerts is PASS (exit 0). New alerts fail (exit 1); transport, auth,
or event-history errors are inconclusive (exit 2).

Offline unit tests:

    python -m unittest discover -s redteam/tests -v

## Seeded admin-decoy verification

After the zero-alert baseline, use the existing local demo stack:

    python -m redteam.scripts.admin_decoy_demo

This is a fixed, loopback-only synthetic decoy test. It first checks benign
fixture traffic, then verifies the seeded admin decoy alert, automatic
TARPIT policy, transcript, and forensics classification. No remote hosts or
actual accounts are targeted. It records only a correlated local demo event
and does not alter containment rules or clear existing events.

## Additional seeded local fixture demos

After the normal baseline and admin decoy check, run the remaining fixed
synthetic scenarios against the local stack:

    python -m redteam.scripts.remaining_demos --scenario all

Select breadcrumb, apikey, canary, or combined to run a single case.
Each has a separate synthetic session identity; the combined demonstration
keeps the same identity across its fixed steps. The runner checks the
correlated alert, automatic containment, transcript, and expected forensics
classification, and exits nonzero if any chosen scenario fails. The only
destination is the local proxy; secret values and account response bodies
are never printed. Existing SOC evidence is left intact.

## Unified demo runner

Run one seeded scenario from the repository root:

    python -m redteam.demo_runner --scenario customer
    python -m redteam.demo_runner --scenario recon
    python -m redteam.demo_runner --scenario env
    python -m redteam.demo_runner --scenario apikey
    python -m redteam.demo_runner --scenario canary
    python -m redteam.demo_runner --scenario full

Use --scenario all to run all six in that order. The customer baseline runs
first; if it does not pass, the remaining checks are skipped. The combined
case is called full. The CLI returns nonzero when a check does not pass.
Only the fixed loopback origin http://127.0.0.1:8000 is accepted. Customer
credentials use the existing hidden prompt or process-local environment.
Run on the seeded idle demo stack, never on real services.

Install the Red Team dependencies into the isolated Python environment
with python -m pip install -r redteam/requirements.txt.

MITRE JSON labels mirror the current backend fixture assessment table.
The legacy path_traversal_bruteforce key denotes the breadcrumb check here;
the demo does not perform generic traversal or brute force.
These are illustrative detection mappings, not proof of a real exploit.
