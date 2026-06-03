import re
import logging
from dataclasses import dataclass

from config import SEVERITY_WEIGHTS

logger = logging.getLogger("patterns")


@dataclass
class CustomFinding:
    contract_id: str
    contract_path: str
    repo_name: str
    check: str
    severity: str
    title: str
    description: str
    impact: str
    recommendation: str
    lines: list[int]
    detector_source: str
    weight: float

    @property
    def is_reportable(self) -> bool:
        return self.severity in ("High", "Medium")


PATTERNS = [
    {
        "check": "flash-loan-price-manipulation",
        "severity": "High",
        "title": "Flash Loan Price Manipulation Vector",
        "description": (
            "The contract relies on spot price from a DEX pair for critical logic "
            "(lending, liquidation, swaps). This can be manipulated via flash loans "
            "in a single transaction, enabling theft of funds."
        ),
        "recommendation": (
            "Use TWAP (Time-Weighted Average Price) oracles instead of spot prices. "
            "Consider using Chainlink price feeds for critical price-dependent operations. "
            "Implement a minimum delay between price updates and sensitive operations."
        ),
        "regexes": [
            r"getReserves\s*\(\s*\)",
            r"getAmountsOut|getAmountsIn",
            r"swapExactTokensForTokens|swapETHForExactTokens",
            r"\.balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)",
        ],
        "require_all": 2,
    },
    {
        "check": "spot-price-oracle",
        "severity": "High",
        "title": "Spot Price Oracle Manipulation",
        "description": (
            "Contract uses a DEX pair's current ratio (reserve0/reserve1) as a price oracle. "
            "This is trivially manipulated via flash loans, sandwich attacks, or even simple swaps. "
            "Any protocol relying on this for lending, margin, or settlement is at critical risk."
        ),
        "recommendation": (
            "Replace spot price with TWAP from Uniswap V2/V3 oracle, Chainlink Price Feed, "
            "or Pyth Network. For custom oracles, require multiple independent sources with "
            "a median/majority consensus mechanism."
        ),
        "regexes": [
            r"reserve0|reserve1|getReserves",
            r"reserve0\s*[*/]\s*10\*\*|reserve1\s*[*/]\s*10\*\*",
            r"price\s*=\s*.*reserve|amount\s*=\s*.*reserve",
        ],
        "require_all": 2,
    },
    {
        "check": "missing-access-control",
        "severity": "High",
        "title": "Missing Access Control on Critical Function",
        "description": (
            "A function that modifies contract state, transfers assets, or changes critical "
            "parameters lacks access control modifiers (onlyOwner, onlyRole, etc.). "
            "Any external caller can exploit this to steal funds or break the protocol."
        ),
        "recommendation": (
            "Add appropriate access control: OpenZeppelin's Ownable for single-owner, "
            "AccessControl for role-based permissions. Never leave asset-transferring "
            "functions unprotected."
        ),
        "regexes": [
            r"function\s+\w+\s*\([^)]*\)\s*external\s*(?!.*onlyOwner|.*onlyRole|.*onlyAdmin|.*require\s*\()",
            r"function\s+\w+\s*\([^)]*\)\s*public\s*(?!.*onlyOwner|.*onlyRole|.*onlyAdmin|.*require\s*\()",
        ],
        "require_all": 1,
        "post_filter": lambda ctx: _has_asset_operation(ctx["source"]) and not _has_access_guard(ctx["source"]),
    },
    {
        "check": "unprotected-selfdestruct",
        "severity": "High",
        "title": "Unprotected Selfdestruct / Contract Destruction",
        "description": (
            "The contract contains a selfdestruct (or equivalent) callable by unauthorized parties. "
            "An attacker can destroy the contract, permanently locking all funds and bricking "
            "dependent protocols."
        ),
        "recommendation": (
            "Protect selfdestruct with multi-sig, timelock, or DAO governance. "
            "Consider using a proxy pattern where destruction is not needed. "
            "Add a minimum delay between initiation and execution."
        ),
        "regexes": [
            r"selfdestruct\s*\(|suicide\s*\(",
        ],
        "require_all": 1,
    },
    {
        "check": "governance-flashloan-attack",
        "severity": "Medium",
        "title": "Governance Flash Loan Attack Vector",
        "description": (
            "Governance voting power is derived from a liquid token balance. An attacker can "
            "flash-loan a large amount of governance tokens, pass malicious proposals, and "
            "repay the loan — all in one transaction."
        ),
        "recommendation": (
            "Use snapshot-based voting power (checkpoint before proposal). "
            "Implement a minimum holding period before tokens grant voting rights. "
            "Use vote-locking (veToken model) to prevent flash loan governance attacks."
        ),
        "regexes": [
            r"getVotes|getCurrentVotes|getPriorVotes",
            r"propose\s*\(|castVote\s*\(",
            r"balanceOf\s*\(\s*msg\.sender\s*\)",
        ],
        "require_all": 2,
    },
    {
        "check": "unchecked-external-call",
        "severity": "Medium",
        "title": "Unchecked External Call in Critical Path",
        "description": (
            "An external call (.call, .delegatecall, .staticcall) is made without checking "
            "the return value in a function that handles assets or state transitions. "
            "Failed calls silently succeed, leading to state inconsistency."
        ),
        "recommendation": (
            "Always check the return value of external calls: "
            "require(success, \"call failed\") or if (!success) revert(). "
            "Consider using function-specific interfaces instead of raw calls."
        ),
        "regexes": [
            r"\.call\s*\{[^}]*\}\s*\([^)]*\)\s*;",
            r"\.delegatecall\s*\(|\.staticcall\s*\(|\.call\s*\([^)]*\)\s*;?",
        ],
        "require_all": 1,
        "post_filter": lambda ctx: not _has_success_check(ctx["source"]),
    },
    {
        "check": "signature-replay",
        "severity": "Medium",
        "title": "Signature Replay Attack Vulnerability",
        "description": (
            "EIP-712 or EIP-2612 permit signatures lack nonce tracking, expiration, or "
            "chain-specific domain separator. An attacker can replay signatures across "
            "chains or transactions to authorize unintended actions."
        ),
        "recommendation": (
            "Include a nonce in the signed data that increments after each use. "
            "Add a deadline/expiry timestamp. Use EIP-712 with proper chain ID "
            "and contract address in the domain separator."
        ),
        "regexes": [
            r"ecrecover\s*\(",
            r"permit\s*\(|\.permit\s*\(",
            r"ECDSA\.recover|SignatureChecker",
        ],
        "require_all": 1,
        "post_filter": lambda ctx: not (_has_nonce(ctx["source"]) and _has_deadline(ctx["source"])),
    },
    {
        "check": "sandwich-attack-surface",
        "severity": "Medium",
        "title": "Sandwich Attack Vulnerability",
        "description": (
            "The contract performs on-chain swaps without slippage protection (minAmountOut). "
            "MEV bots can sandwich the transaction: front-run to inflate price, let the victim "
            "trade at bad price, then back-run to profit."
        ),
        "recommendation": (
            "Always specify minAmountOut for swaps. Use off-chain signed orders with "
            "expiration. Consider using RFQ (Request for Quote) systems or private "
            "mempools (Flashbots) for large trades."
        ),
        "regexes": [
            r"amountOutMin\s*:\s*0\b|amountOutMin\s*=\s*0\b",
            r"swap\s*\([^)]*\)\s*(?:public|external)",
        ],
        "require_all": 1,
    },
    {
        "check": "erc20-fee-on-transfer",
        "severity": "Medium",
        "title": "Fee-On-Transfer Token Incompatibility",
        "description": (
            "Contract assumes the full transfer amount arrives after ERC20 transferFrom. "
            "Fee-on-transfer tokens (USDT, PAXG, etc.) deduct a fee, so the actual received "
            "amount is less than specified. This leads to accounting errors."
        ),
        "recommendation": (
            "Measure balance before and after transfer to determine actual received amount. "
            "Maintain a token blacklist or whitelist for supported tokens. "
            "Warn users that fee-on-transfer tokens are not supported."
        ),
        "regexes": [
            r"transferFrom\s*\([^)]+\)\s*;",
            r"\.transfer\s*\([^)]*\bamount\b[^)]*\)",
        ],
        "require_all": 1,
        "post_filter": lambda ctx: not _measures_balance_delta(ctx["source"]),
    },
]


def _has_asset_operation(source: str) -> bool:
    return bool(re.search(
        r"\.transfer\s*\(|\.transferFrom\s*\(|\.call\s*\{.*value|\.withdraw\s*\(|"
        r"selfdestruct|suicide\s*\(|mint\s*\(|burn\s*\(",
        source,
    ))


def _has_access_guard(source: str) -> bool:
    return bool(re.search(
        r"onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyAuth|require\s*\(\s*msg\.sender\s*==|"
        r"require\s*\(\s*owner\s*==|AccessControl|Ownable|hasRole",
        source,
    ))


def _has_success_check(source: str) -> bool:
    lines = source.split("\n")
    for i, line in enumerate(lines):
        if re.search(r"\.(?:call|delegatecall|staticcall)\s*[\{\(]", line):
            for j in range(i, min(i + 4, len(lines))):
                if re.search(r"require\s*\(.*success|if\s*\(.*!success|require\s*\(.*bool", lines[j]):
                    return True
    return False


def _has_nonce(source: str) -> bool:
    return bool(re.search(r"nonce\s*[=+!<>]|nonce\.toString|nonces\s*\[", source, re.IGNORECASE))


def _has_deadline(source: str) -> bool:
    return bool(re.search(r"deadline|expir\w+|block\.timestamp\s*[<>=]", source, re.IGNORECASE))


def _measures_balance_delta(source: str) -> bool:
    return bool(re.search(r"balanceAfter\s*-|after\s*-\s*before|\.balanceOf\s*\([^)]+\)\s*-", source))


def run_custom_detectors(source: str, contract_id: str, contract_path: str, repo_name: str) -> list[CustomFinding]:
    findings: list[CustomFinding] = []
    lines = source.split("\n")

    for pattern in PATTERNS:
        matches = 0
        matched_lines: list[int] = []

        for regex in pattern["regexes"]:
            for i, line in enumerate(lines, 1):
                if re.search(regex, line, re.IGNORECASE):
                    matches += 1
                    matched_lines.append(i)
                    break

        required = pattern["require_all"]
        if matches < required:
            continue

        post_filter = pattern.get("post_filter")
        if post_filter and not post_filter({"source": source}):
            continue

        findings.append(CustomFinding(
            contract_id=contract_id,
            contract_path=contract_path,
            repo_name=repo_name,
            check=pattern["check"],
            severity=pattern["severity"],
            title=pattern["title"],
            description=pattern["description"],
            impact=pattern["description"],
            recommendation=pattern["recommendation"],
            lines=matched_lines,
            detector_source="custom",
            weight=SEVERITY_WEIGHTS.get(pattern["severity"], 0.5),
        ))

    return findings
