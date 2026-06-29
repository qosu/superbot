import asyncio
import logging
import logging.handlers
from pathlib import Path

from core.scanner import scan_github, scan_watchlist
from core.analyzer import analyze_contract
from core.reporter import (
    generate_report,
    save_report,
    save_findings_json,
    print_findings_summary,
)
from core.submitter import auto_submit, get_submission_stats
from config import DATA_DIR, SCAN_DAYS_BACK, SCAN_MAX_REPOS

LOG_PATH = Path(__file__).resolve().parent.parent / "superbot.log"
_file_handler = logging.handlers.RotatingFileHandler(
    str(LOG_PATH), maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
)

_logging_setup = False

def setup_logging():
    global _logging_setup
    if _logging_setup:
        return
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[_file_handler, logging.StreamHandler()],
    )
    _logging_setup = True

logger = logging.getLogger("superbot")

CONTRACTS_DIR = DATA_DIR / "contracts"
CONTRACTS_DIR.mkdir(parents=True, exist_ok=True)

_bot_ref = None


def set_bot(bot_module):
    global _bot_ref
    _bot_ref = bot_module


async def run_once(days_back: int = 3, max_repos: int = 10, auto_submit_enabled: bool = True,
                   notify: bool = False):
    logger.info(f"=== Scan cycle: {days_back}d back, max {max_repos} repos ===")

    watchlist_contracts = await scan_watchlist(CONTRACTS_DIR, days_back=days_back)
    logger.info(f"Watchlist: {len(watchlist_contracts)} contracts")

    search_limit = max(0, max_repos - len(watchlist_contracts))
    search_contracts = []
    if search_limit > 0:
        search_contracts = await scan_github(CONTRACTS_DIR, days_back=days_back, max_repos=search_limit)

    contracts = watchlist_contracts + search_contracts
    if not contracts:
        logger.info("No new contracts found")
        return

    total_findings = 0
    high_findings = 0
    medium_findings = 0
    submissions = 0

    for contract in contracts:
        logger.info(f"Analyzing: {contract.contract_id} ({contract.repo_full_name})")

        findings = analyze_contract(
            CONTRACTS_DIR / f"{contract.contract_id}.sol",
            contract.contract_id,
            contract.repo_full_name,
        )

        print_findings_summary(findings, contract.contract_id, contract.repo_full_name)

        if findings:
            source_snippet = contract.source[:4000] if hasattr(contract, 'source') else ""
            report = generate_report(
                findings, contract.contract_id, contract.path,
                contract.repo_full_name, source_snippet,
            )
            save_report(report, contract.contract_id)
            save_findings_json(findings, contract.contract_id)

            n_high = sum(1 for f in findings if f.severity == "High")
            n_medium = sum(1 for f in findings if f.severity == "Medium")
            total_findings += len(findings)
            high_findings += n_high
            medium_findings += n_medium

            if auto_submit_enabled:
                result = await auto_submit(findings, contract.contract_id, contract.repo_url)
                submissions += len([r for r in result if r.get("status") == "submitted"])

            if notify and _bot_ref and (n_high > 0 or n_medium > 0):
                await _bot_ref.send_findings_notification(
                    findings, contract.contract_id, contract.repo_full_name,
                    contract.repo_url, n_high, n_medium,
                )

    stats = get_submission_stats()
    logger.info(
        f"=== Cycle complete: {len(contracts)} contracts, "
        f"{total_findings} findings ({high_findings} high), "
        f"{submissions} submitted, "
        f"${stats['total_reward_usd']:.2f} total rewards ==="
    )

    if notify and _bot_ref:
        await _bot_ref.send_cycle_summary(
            len(contracts), total_findings, high_findings,
            submissions, stats['total_reward_usd'],
        )


async def run_continuous(interval_hours: int = 6):
    logger.info(f"Starting continuous mode: scan every {interval_hours}h")

    try:
        while True:
            try:
                await run_once(
                    days_back=SCAN_DAYS_BACK,
                    max_repos=SCAN_MAX_REPOS,
                    auto_submit_enabled=True,
                    notify=True,
                )
            except Exception as e:
                logger.exception(f"Scan cycle failed: {e}")

            stats = get_submission_stats()
            logger.info(
                f"Lifetime: {stats['total_submissions']} submissions, "
                f"${stats['total_reward_usd']:.2f} rewards"
            )
            logger.info(f"Sleeping {interval_hours}h...")
            await asyncio.sleep(interval_hours * 3600)
    finally:
        if _bot_ref:
            await _bot_ref.stop_bot()
