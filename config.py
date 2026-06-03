import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"
DATA_DIR.mkdir(exist_ok=True)

DB_PATH = DATA_DIR / "findings.db"
REPORTS_DIR = DATA_DIR / "reports"
REPORTS_DIR.mkdir(exist_ok=True)

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
ETHERSCAN_API_KEY = os.environ.get("ETHERSCAN_API_KEY", "")
IMMUNEFI_API_KEY = os.environ.get("IMMUNEFI_API_KEY", "")

GITHUB_SEARCH_QUERIES = [
    "solidity contract language:Solidity pushed:>={days}",
    "smart contract language:Solidity created:>={days}",
    "defi protocol language:Solidity pushed:>={days}",
]

GITHUB_PER_PAGE = 30
GITHUB_MAX_PAGES = 5

SLITHER_TIMEOUT = 120
SLITHER_DETECTORS = [
    "reentrancy-eth",
    "reentrancy-no-eth",
    "reentrancy-benign",
    "reentrancy-events",
    "unchecked-lowlevel",
    "arbitrary-send-erc20",
    "arbitrary-send-eth",
    "incorrect-equality",
    "unchecked-transfer",
    "divide-before-multiply",
    "weak-prng",
    "shadowing-state",
    "delegatecall",
    "locked-ether",
    "tx-origin",
    "uninitialized-state",
    "incorrect-erc721",
    "incorrect-erc20",
    "storage-array",
    "unused-return",
    "timestamp",
    "assembly",
    "pragma",
    "solc-version",
]

SEVERITY_WEIGHTS = {
    "High": 1.0,
    "Medium": 0.6,
    "Low": 0.3,
    "Informational": 0.1,
}

MIN_SEVERITY_FOR_REPORT = "Medium"

IMMUNEFI_BOUNTY_MIN = 5000
SHERLOCK_CONTESTS_URL = "https://api.sherlock.xyz/contests/active"
CANTINA_CONTESTS_URL = "https://cantina.xyz/api/contests/active"

TELEGRAM_TOKEN = os.environ.get("SUPERBOT_TG_TOKEN", "")
TELEGRAM_CHAT_ID = int(os.environ.get("SUPERBOT_CHAT_ID", "0"))

SLITHER_PATH = str(ROOT / ".venv" / "bin" / "slither")

SCAN_INTERVAL_HOURS = int(os.environ.get("SUPERBOT_INTERVAL", "6"))
SCAN_DAYS_BACK = int(os.environ.get("SUPERBOT_DAYS_BACK", "3"))
SCAN_MAX_REPOS = int(os.environ.get("SUPERBOT_MAX_REPOS", "10"))
