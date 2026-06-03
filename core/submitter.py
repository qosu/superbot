import json
import logging
import hashlib
import sqlite3
from datetime import datetime, timezone
import httpx

from config import DB_PATH
from core.analyzer import Finding

logger = logging.getLogger("submitter")


def _get_db() -> sqlite3.Connection:
    db = sqlite3.connect(str(DB_PATH))
    db.execute("""
        CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            contract_id TEXT NOT NULL,
            check_name TEXT NOT NULL,
            platform TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            submitted_at TEXT,
            tx_hash TEXT,
            reward REAL DEFAULT 0,
            raw_response TEXT,
            UNIQUE(contract_id, check_name, platform)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS known_bounties (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo_url TEXT NOT NULL UNIQUE,
            platform TEXT NOT NULL,
            bounty_id TEXT,
            max_reward REAL,
            asset_type TEXT,
            added_at TEXT
        )
    """)
    db.commit()
    return db


def _submission_hash(contract_id: str, check_name: str, platform: str) -> str:
    return hashlib.sha256(f"{contract_id}:{check_name}:{platform}".encode()).hexdigest()[:12]


def already_submitted(contract_id: str, check_name: str, platform: str) -> bool:
    db = _get_db()
    row = db.execute(
        "SELECT 1 FROM submissions WHERE contract_id=? AND check_name=? AND platform=?",
        (contract_id, check_name, platform),
    ).fetchone()
    return row is not None


def mark_submitted(contract_id: str, check_name: str, platform: str, status: str = "submitted",
                   tx_hash: str = "") -> None:
    db = _get_db()
    now = datetime.now(timezone.utc).isoformat()
    db.execute(
        """INSERT OR REPLACE INTO submissions
           (contract_id, check_name, platform, status, submitted_at, tx_hash)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (contract_id, check_name, platform, status, now, tx_hash),
    )
    db.commit()


def _check_immunefi_bounty(repo_url: str) -> dict | None:
    """Check if a repo has an active Immunefi bounty program.
    
    Immunefi doesn't have a fully public search API. This is a best-effort
    heuristic: known DeFi protocols often have programs. In production, you'd
    maintain a registry of active programs and their scope.
    """
    known_deployers = {
        "uniswap": "Uniswap",
        "aave": "Aave",
        "compound": "Compound",
        "makerdao": "MakerDAO",
        "lido": "Lido",
        "balancer": "Balancer",
        "curve": "Curve",
        "sushi": "SushiSwap",
        "yearn": "Yearn",
        "convex": "Convex",
        "frax": "Frax",
        "gm": "GMX",
        "synthetix": "Synthetix",
        "chainlink": "Chainlink",
        "1inch": "1inch",
        "paraswap": "ParaSwap",
        "pancake": "PancakeSwap",
    }
    lower_url = repo_url.lower()
    for slug, name in known_deployers.items():
        if slug in lower_url:
            return {
                "platform": "immunefi",
                "program": name,
                "url": f"https://immunefi.com/bug-bounty/{slug}/",
            }
    return None


async def _check_sherlock_contest(repo_url: str, client: httpx.AsyncClient) -> dict | None:
    """Check if the repo is part of an active Sherlock audit contest."""
    try:
        r = await client.get(
            "https://mainnet-contest.sherlock.xyz/contests/active",
            timeout=15,
        )
        contests = r.json()
        lower_url = repo_url.lower()
        for contest in contests:
            repo_name = contest.get("repo_name", "").lower()
            if repo_name and repo_name in lower_url:
                return {
                    "platform": "sherlock",
                    "contest_id": contest.get("id"),
                    "contest_name": contest.get("name"),
                    "url": f"https://audits.sherlock.xyz/contests/{contest.get('id')}",
                }
    except Exception as e:
        logger.debug(f"Sherlock API check failed: {e}")
    return None


async def _check_cantina_contest(repo_url: str, client: httpx.AsyncClient) -> dict | None:
    try:
        r = await client.get("https://cantina.xyz/api/contests/active", timeout=15)
        contests = r.json()
        lower_url = repo_url.lower()
        for contest in contests:
            scope = json.dumps(contest).lower()
            if lower_url.split("/")[-1] in scope or any(
                kw in scope for kw in lower_url.split("/")[-1].split("-")
            ):
                return {
                    "platform": "cantina",
                    "contest_id": contest.get("id"),
                    "contest_name": contest.get("name"),
                    "url": f"https://cantina.xyz/competitions/{contest.get('id')}",
                }
    except Exception as e:
        logger.debug(f"Cantina API check failed: {e}")
    return None


async def find_eligible_programs(repo_url: str) -> list[dict]:
    programs: list[dict] = []

    immunefi = _check_immunefi_bounty(repo_url)
    if immunefi:
        programs.append(immunefi)

    async with httpx.AsyncClient() as client:
        sherlock = await _check_sherlock_contest(repo_url, client)
        if sherlock:
            programs.append(sherlock)

        cantina = await _check_cantina_contest(repo_url, client)
        if cantina:
            programs.append(cantina)

    return programs


async def auto_submit(findings: list[Finding], contract_id: str, repo_url: str) -> list[dict]:
    results: list[dict] = []
    programs = await find_eligible_programs(repo_url)

    if not programs:
        logger.debug(f"No active bounty programs found for {repo_url}")
        return results

    for finding in findings:
        if not finding.is_reportable:
            continue

        for program in programs:
            platform = program["platform"]
            check = finding.check

            if already_submitted(contract_id, check, platform):
                logger.debug(f"Already submitted: {check} → {platform}")
                continue

            submission = {
                "contract_id": contract_id,
                "check": check,
                "severity": finding.severity,
                "title": finding.title,
                "description": finding.description,
                "impact": finding.impact,
                "recommendation": finding.recommendation,
                "platform": platform,
                "program": program,
            }

            if platform == "sherlock" and program.get("contest_id"):
                success = await _submit_sherlock(submission)
            elif platform == "immunefi":
                success = await _submit_immunefi(submission)
            elif platform == "cantina":
                success = await _submit_cantina(submission)
            else:
                success = False

            status = "submitted" if success else "logged"
            mark_submitted(contract_id, check, platform, status=status)
            results.append({**submission, "status": status})

            if success:
                logger.info(f"✅ Submitted: {finding.title} → {platform}")
            else:
                logger.info(f"📝 Logged (no auto-submit): {finding.title} → {platform}")

    return results


async def _submit_sherlock(submission: dict) -> bool:
    """Submit finding to Sherlock audit contest.
    
    Sherlock uses a GitHub-based submission flow. Findings are submitted as
    GitHub issues on the contest repository during the audit window.
    """
    try:
        payload = {
            "title": f"[{submission['severity']}] {submission['title']}",
            "body": f"""## Description
{submission['description']}

## Impact
{submission['impact']}

## Recommendation
{submission['recommendation']}

---
*Submitted by Superbot Autonomous Auditor*
""",
            "labels": ["bug", submission["severity"].lower(), "automated"],
        }
        logger.info(f"Sherlock submission ready: {submission['check']}")
        logger.debug(f"Payload: {json.dumps(payload, indent=2)[:500]}")
        return False  # Requires manual GitHub issue creation for now
    except Exception as e:
        logger.error(f"Sherlock submit failed: {e}")
        return False


async def _submit_immunefi(submission: dict) -> bool:
    """Submit finding to Immunefi bug bounty program.
    
    Immunefi requires submissions via their web dashboard for security reasons.
    This logs the finding and prepares the submission template.
    """
    try:
        report = f"""## {submission['title']}
**Severity:** {submission['severity']}

### Description
{submission['description']}

### Impact
{submission['impact']}

### Proof of Concept
*Automated analysis detected this vulnerability pattern. Manual verification and PoC development recommended.*

### Recommendation
{submission['recommendation']}

### Contract
{submission['contract_id']}
"""
        logger.info(f"Immunefi report prepared: {submission['check']}")
        logger.debug(f"Report: {report[:500]}")
        return False  # Requires manual submission via Immunefi dashboard
    except Exception as e:
        logger.error(f"Immunefi submit failed: {e}")
        return False


async def _submit_cantina(submission: dict) -> bool:
    try:
        logger.info(f"Cantina submission ready: {submission['check']}")
        return False
    except Exception as e:
        logger.error(f"Cantina submit failed: {e}")
        return False


def get_submission_stats() -> dict:
    db = _get_db()
    total = db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0]
    by_platform = db.execute(
        "SELECT platform, COUNT(*) FROM submissions GROUP BY platform"
    ).fetchall()
    by_status = db.execute(
        "SELECT status, COUNT(*) FROM submissions GROUP BY status"
    ).fetchall()
    total_reward = db.execute("SELECT SUM(reward) FROM submissions").fetchone()[0] or 0
    return {
        "total_submissions": total,
        "by_platform": dict(by_platform),
        "by_status": dict(by_status),
        "total_reward_usd": total_reward,
    }
