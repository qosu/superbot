import asyncio
import logging
from pathlib import Path

from telegram import Update, BotCommand
from telegram.constants import ParseMode
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
)

from config import (
    TELEGRAM_TOKEN,
    TELEGRAM_CHAT_ID,
    SCAN_INTERVAL_HOURS,
    SCAN_DAYS_BACK,
    SCAN_MAX_REPOS,
)
from core.submitter import get_submission_stats

logger = logging.getLogger("superbot.tg")

_scan_lock = asyncio.Lock()
_last_scan: float = 0
_notify_chat_ids: set[int] = set()
_app: Application | None = None


def _fmt_severity(severity: str) -> str:
    return {"High": "🔴", "Medium": "🟠", "Low": "🟡", "Informational": "🔵"}.get(severity, "⚪")


def _fmt_finding(f) -> str:
    emoji = _fmt_severity(f.severity)
    lines = f" (L{f.lines[0]}-{f.lines[-1]})" if hasattr(f, 'lines') and f.lines else ""
    return f"{emoji} [{f.severity}] {f.title}{lines}\n  `{f.check}` — {f.repo_name}"


async def send_findings_notification(findings: list, contract_id: str, repo_name: str,
                                     repo_url: str, high_count: int, medium_count: int) -> None:
    if not _app or not _notify_chat_ids:
        return

    high = [f for f in findings if f.severity == "High"]
    medium = [f for f in findings if f.severity == "Medium"]

    if not high and not medium:
        return

    lines = [f"🎯 *{repo_name}* found {len(findings)} issues"]
    lines.append(f"🔴 {len(high)} High  🟠 {len(medium)} Medium")
    lines.append(f"🔗 {repo_url}")
    lines.append("")

    for f in high[:5]:
        lines.append(_fmt_finding(f))
    for f in medium[:3]:
        lines.append(_fmt_finding(f))

    if len(findings) > 8:
        lines.append(f"_\u2026and {len(findings) - 8} more_")

    text = "\n".join(lines)
    for chat_id in _notify_chat_ids:
        try:
            await _app.bot.send_message(chat_id=chat_id, text=text, parse_mode=ParseMode.MARKDOWN)
        except Exception as e:
            logger.error(f"Failed notify {chat_id}: {e}")


async def send_cycle_summary(contracts_scanned: int, total_findings: int, high_count: int,
                              submissions: int, rewards: float) -> None:
    if not _app or not _notify_chat_ids:
        return

    stats = get_submission_stats()
    text = (
        f"📊 *Scan Cycle Complete*\n"
        f"Contracts: {contracts_scanned} | Findings: {total_findings} (🔴{high_count})\n"
        f"Submitted: {submissions}\n"
        f"Lifetime: {stats['total_submissions']} subs, ${stats['total_reward_usd']:,.2f}\n"
        f"Next scan: {SCAN_INTERVAL_HOURS}h"
    )
    for chat_id in _notify_chat_ids:
        try:
            await _app.bot.send_message(chat_id=chat_id, text=text, parse_mode=ParseMode.MARKDOWN)
        except Exception as e:
            logger.error(f"Failed summary notify {chat_id}: {e}")


async def start_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = update.effective_chat.id if update.effective_chat else 0
    _notify_chat_ids.add(chat_id)

    stats = get_submission_stats()
    text = (
        "🦅 *Superbot Autonomous Bug Hunter*\n\n"
        f"• Scan interval: {SCAN_INTERVAL_HOURS}h\n"
        f"• Days back: {SCAN_DAYS_BACK}d\n"
        f"• Max repos/cycle: {SCAN_MAX_REPOS}\n\n"
        f"Lifetime: {stats['total_submissions']} submissions\n"
        f"Rewards: ${stats['total_reward_usd']:,.2f}\n\n"
        "/scan — trigger manual scan\n"
        "/stats — submission stats\n"
        "/status — check if bot is running"
    )
    await update.message.reply_text(text, parse_mode=ParseMode.MARKDOWN)


async def scan_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    from main import run_once

    chat_id = update.effective_chat.id if update.effective_chat else 0
    _notify_chat_ids.add(chat_id)

    async with _scan_lock:
        await update.message.reply_text("🔍 Starting manual scan\u2026")
        try:
            await run_once(
                days_back=SCAN_DAYS_BACK,
                max_repos=SCAN_MAX_REPOS,
                auto_submit_enabled=True,
                notify=True,
            )
            stats = get_submission_stats()
            await update.message.reply_text(
                f"✅ Scan complete.\n"
                f"Lifetime: {stats['total_submissions']} subs, ${stats['total_reward_usd']:,.2f}"
            )
        except Exception as e:
            await update.message.reply_text(f"❌ Scan failed: {e}")


async def stats_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat_id = update.effective_chat.id if update.effective_chat else 0
    _notify_chat_ids.add(chat_id)

    stats = get_submission_stats()
    by_platform = "\n".join(f"  • {k}: {v}" for k, v in stats['by_platform'].items())
    by_status = "\n".join(f"  • {k}: {v}" for k, v in stats['by_status'].items())

    text = (
        f"📊 *Superbot Stats*\n\n"
        f"Total submissions: *{stats['total_submissions']}*\n"
        f"Total rewards: *${stats['total_reward_usd']:,.2f}*\n\n"
        f"*By Platform:*\n{by_platform}\n\n"
        f"*By Status:*\n{by_status}"
    )
    await update.message.reply_text(text, parse_mode=ParseMode.MARKDOWN)


async def status_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    db_path = Path(__file__).resolve().parent / "data" / "findings.db"
    db_exists = db_path.exists()
    db_size = db_path.stat().st_size if db_exists else 0

    reports_dir = Path(__file__).resolve().parent / "data" / "reports"
    report_count = len(list(reports_dir.glob("*.json"))) if reports_dir.exists() else 0

    text = (
        f"🟢 *Superbot is running*\n\n"
        f"DB: {'exists' if db_exists else 'empty'} ({db_size:,} bytes)\n"
        f"Reports: {report_count} generated\n"
        f"Notified chats: {len(_notify_chat_ids)}\n"
    )
    await update.message.reply_text(text, parse_mode=ParseMode.MARKDOWN)


async def _post_init(app: Application) -> None:
    if TELEGRAM_CHAT_ID:
        _notify_chat_ids.add(TELEGRAM_CHAT_ID)
    commands = [
        BotCommand("start", "Register for alerts"),
        BotCommand("scan", "Trigger manual scan"),
        BotCommand("stats", "Submission statistics"),
        BotCommand("status", "Bot health check"),
    ]
    await app.bot.set_my_commands(commands)
    logger.info(f"Bot initialized, {len(_notify_chat_ids)} notify targets")


async def start_bot() -> Application:
    global _app

    if not TELEGRAM_TOKEN:
        logger.warning("No TELEGRAM_TOKEN set — bot disabled")
        return None

    _app = Application.builder().token(TELEGRAM_TOKEN).post_init(_post_init).build()
    _app.add_handler(CommandHandler("start", start_cmd))
    _app.add_handler(CommandHandler("scan", scan_cmd))
    _app.add_handler(CommandHandler("stats", stats_cmd))
    _app.add_handler(CommandHandler("status", status_cmd))

    await _app.initialize()
    await _app.start()
    await _app.updater.start_polling()
    logger.info("Telegram bot started")
    return _app


async def stop_bot() -> None:
    global _app
    if _app:
        await _app.updater.stop()
        await _app.stop()
        await _app.shutdown()
        _app = None
        logger.info("Telegram bot stopped")
