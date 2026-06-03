import asyncio
import logging
import logging.handlers
import sys
from pathlib import Path

from core.scanner import scan_github
from core.analyzer import analyze_contract
from core.reporter import (
    generate_report,
    save_report,
    save_findings_json,
    print_findings_summary,
)
from core.submitter import auto_submit, get_submission_stats
from config import DATA_DIR, SCAN_INTERVAL_HOURS, SCAN_DAYS_BACK, SCAN_MAX_REPOS
from bot import start_bot, stop_bot, send_findings_notification, send_cycle_summary

LOG_PATH = Path(__file__).resolve().parent / "superbot.log"
_file_handler = logging.handlers.RotatingFileHandler(
    str(LOG_PATH), maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[_file_handler, logging.StreamHandler()],
)
logger = logging.getLogger("superbot")

CONTRACTS_DIR = DATA_DIR / "contracts"
CONTRACTS_DIR.mkdir(parents=True, exist_ok=True)


async def run_once(days_back: int = 3, max_repos: int = 10, auto_submit_enabled: bool = True,
                   notify: bool = False):
    logger.info(f"=== Scan cycle: {days_back}d back, max {max_repos} repos ===")

    contracts = await scan_github(CONTRACTS_DIR, days_back=days_back, max_repos=max_repos)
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

            if notify and (n_high > 0 or n_medium > 0):
                await send_findings_notification(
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

    if notify:
        await send_cycle_summary(
            len(contracts), total_findings, high_findings,
            submissions, stats['total_reward_usd'],
        )


async def run_continuous(interval_hours: int = 6):
    logger.info(f"Starting continuous mode: scan every {interval_hours}h")

    _bot_app = await start_bot()

    try:
        while True:
            try:
                await run_once(
                    days_back=max(interval_hours // 2, 1),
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
        await stop_bot()


async def main():
    bot_app = await start_bot()
    if not bot_app:
        logger.warning("Bot not started (no token). Running headless scan once.")
        await run_once(
            days_back=SCAN_DAYS_BACK,
            max_repos=SCAN_MAX_REPOS,
            auto_submit_enabled=True,
            notify=False,
        )
        return

    await run_continuous(interval_hours=SCAN_INTERVAL_HOURS)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Superbot Autonomous Bug Bounty Hunter")
    parser.add_argument("--once", action="store_true", help="Run single scan cycle")
    parser.add_argument("--continuous", action="store_true", help="Run continuously with Telegram bot")
    parser.add_argument("--days", type=int, default=SCAN_DAYS_BACK, help="Days back to search")
    parser.add_argument("--max-repos", type=int, default=SCAN_MAX_REPOS, help="Max repos to scan")
    parser.add_argument("--interval", type=int, default=SCAN_INTERVAL_HOURS, help="Hours between cycles")
    parser.add_argument("--no-submit", action="store_true", help="Disable auto-submit")
    parser.add_argument("--stats", action="store_true", help="Show submission stats")

    args = parser.parse_args()

    if args.stats:
        stats = get_submission_stats()
        print(f"Total submissions: {stats['total_submissions']}")
        print(f"By platform: {stats['by_platform']}")
        print(f"By status: {stats['by_status']}")
        print(f"Total rewards: ${stats['total_reward_usd']:.2f}")
        sys.exit(0)

    if args.continuous:
        asyncio.run(main())
    elif args.once:
        asyncio.run(run_once(
            days_back=args.days,
            max_repos=args.max_repos,
            auto_submit_enabled=not args.no_submit,
            notify=True,
        ))
    else:
        parser.print_help()
