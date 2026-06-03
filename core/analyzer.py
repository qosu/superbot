import json
import logging
import subprocess
import tempfile
from pathlib import Path
from dataclasses import dataclass, field

from config import SLITHER_TIMEOUT, SLITHER_DETECTORS, MIN_SEVERITY_FOR_REPORT, SEVERITY_WEIGHTS, SLITHER_PATH
from core.patterns import run_custom_detectors

logger = logging.getLogger("analyzer")


@dataclass
class Finding:
    contract_id: str
    contract_path: str
    repo_name: str
    check: str
    severity: str  # High, Medium, Low, Informational
    title: str
    description: str
    impact: str
    recommendation: str
    lines: list[int] = field(default_factory=list)
    detector_source: str = "slither"
    weight: float = 1.0

    @property
    def is_reportable(self) -> bool:
        severities = {"High": 4, "Medium": 3, "Low": 2, "Informational": 1}
        threshold = severities.get(MIN_SEVERITY_FOR_REPORT, 3)
        return severities.get(self.severity, 0) >= threshold


_MANUAL_CHECK_MAP = {
    "reentrancy-eth": {
        "title": "Reentrancy Vulnerability (ETH transfer)",
        "impact": "Attacker can recursively call the vulnerable function before state updates complete, draining ETH from the contract.",
        "recommendation": "Follow checks-effects-interactions pattern. Use ReentrancyGuard from OpenZeppelin. Ensure all state changes occur before external calls.",
    },
    "reentrancy-no-eth": {
        "title": "Reentrancy Vulnerability (non-ETH)",
        "impact": "External contract can re-enter through non-ETH transfers (ERC20, ERC721, ERC1155), potentially manipulating contract state.",
        "recommendation": "Apply reentrancy guards to all functions that make external calls. Consider using CEI pattern.",
    },
    "unchecked-lowlevel": {
        "title": "Unchecked Low-Level Call Return Value",
        "impact": "Failed low-level calls (call, delegatecall, staticcall, send) silently fail without reverting, leading to inconsistent state.",
        "recommendation": "Always check the return value of low-level calls and revert on failure.",
    },
    "arbitrary-send-erc20": {
        "title": "Arbitrary ERC20 Transfer From",
        "impact": "Function uses arbitrary from-address with transferFrom allowing theft of tokens from any approved address.",
        "recommendation": "Never let users specify the 'from' parameter in transferFrom. Use msg.sender as the from address.",
    },
    "arbitrary-send-eth": {
        "title": "Arbitrary ETH Send",
        "impact": "Function allows sending ETH to an arbitrary address controlled by the caller, enabling theft of contract funds.",
        "recommendation": "Restrict the destination address or add access controls. Never let untrusted callers control where ETH is sent.",
    },
    "delegatecall": {
        "title": "Dangerous Delegatecall Usage",
        "impact": "Delegatecall preserves the caller's context. If the target address is controllable, an attacker can execute arbitrary code with the contract's storage permissions.",
        "recommendation": "Avoid delegatecall to user-controlled addresses. If necessary, maintain a whitelist of trusted implementation contracts.",
    },
    "tx-origin": {
        "title": "tx.origin Authentication Vulnerability",
        "impact": "Using tx.origin for authentication is vulnerable to phishing attacks. A malicious contract can trick users into calling it, which then calls the victim contract with tx.origin == user.",
        "recommendation": "Replace tx.origin with msg.sender for all authentication checks.",
    },
    "uninitialized-state": {
        "title": "Uninitialized State Variable",
        "impact": "State variables that are never initialized may have default values leading to unexpected behavior or vulnerabilities.",
        "recommendation": "Explicitly initialize all state variables in the constructor or at declaration.",
    },
    "locked-ether": {
        "title": "Locked Ether Vulnerability",
        "impact": "Contract receives ETH but has no withdrawal function, causing funds to be permanently locked.",
        "recommendation": "Implement a withdrawal function with proper access controls or use pull-over-push pattern.",
    },
    "weak-prng": {
        "title": "Weak Pseudo-Random Number Generator",
        "impact": "Using on-chain values (block.timestamp, block.prevrandao, blockhash) for randomness allows miners/validators to manipulate outcomes.",
        "recommendation": "Use Chainlink VRF or commit-reveal schemes for randomness. Never rely on on-chain values alone.",
    },
    "timestamp": {
        "title": "Block Timestamp Manipulation",
        "impact": "Miners can manipulate block.timestamp within ~900 seconds. Critical logic depending on exact timestamps is vulnerable to manipulation.",
        "recommendation": "Avoid using block.timestamp for critical logic requiring precision. Use block.number for time intervals or Chainlink for oracle-based timing.",
    },
    "incorrect-equality": {
        "title": "Incorrect Equality Comparison",
        "impact": "Strict equality checks can be manipulated or may fail due to precision issues, especially with token balances.",
        "recommendation": "Use >= or <= for balance checks. For ERC20, account for fee-on-transfer tokens.",
    },
    "unchecked-transfer": {
        "title": "Unchecked ERC20 Transfer Return",
        "impact": "Some ERC20 tokens return false instead of reverting on failed transfers. Not checking this return value can lead to silent failures.",
        "recommendation": "Use SafeERC20 library from OpenZeppelin, or require the return value to be true.",
    },
    "divide-before-multiply": {
        "title": "Divide Before Multiply Precision Loss",
        "impact": "Integer division truncates in Solidity. Dividing before multiplying loses precision and can lead to significant calculation errors.",
        "recommendation": "Perform all multiplication before division. Use higher precision intermediate values.",
    },
    "shadowing-state": {
        "title": "State Variable Shadowing",
        "impact": "Shadowing inherited state variables can lead to unexpected behavior where the wrong variable is read or written.",
        "recommendation": "Rename the shadowing variable or restructure inheritance to avoid conflicts.",
    },
    "assembly": {
        "title": "Inline Assembly Usage",
        "impact": "Assembly bypasses Solidity's safety checks. Errors in assembly can corrupt storage, break invariants, or introduce critical vulnerabilities.",
        "recommendation": "Minimize assembly usage. If necessary, thoroughly audit and document every assembly block.",
    },
}


def _run_slither(file_path: Path) -> list[dict]:
    detectors = ",".join(SLITHER_DETECTORS)
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        output_path = tmp.name

    try:
        result = subprocess.run(
            [
                SLITHER_PATH, str(file_path),
                "--detect", detectors,
                "--json", output_path,
                "--no-fail",
            ],
            capture_output=True,
            text=True,
            timeout=SLITHER_TIMEOUT,
        )
        if result.returncode not in (0, 1):
            logger.debug(f"Slither abnormal exit {result.returncode}: {result.stderr[:500]}")
            return []

        try:
            data = json.loads(Path(output_path).read_text())
        except (json.JSONDecodeError, FileNotFoundError):
            return []

        if isinstance(data, dict):
            return data.get("results", {}).get("detectors", [])
        return []
    except subprocess.TimeoutExpired:
        logger.warning(f"Slither timeout on {file_path.name}")
        return []
    except FileNotFoundError:
        logger.error("Slither not found in PATH")
        return []
    finally:
        Path(output_path).unlink(missing_ok=True)


def _parse_slither_result(raw: dict, contract_id: str, contract_path: str, repo_name: str) -> Finding | None:
    check = raw.get("check", "")
    if check not in _MANUAL_CHECK_MAP:
        return None

    severity = raw.get("impact", "Informational")
    info = _MANUAL_CHECK_MAP[check]

    elements = raw.get("elements", [])
    lines = []
    desc_parts = [info["impact"]]
    for el in elements:
        source_mapping = el.get("source_mapping", {})
        if source_mapping.get("lines"):
            lines.extend(source_mapping["lines"])
        if el.get("description"):
            desc_parts.append(el["description"])

    return Finding(
        contract_id=contract_id,
        contract_path=contract_path,
        repo_name=repo_name,
        check=check,
        severity=severity,
        title=info["title"],
        description="\n".join(desc_parts),
        impact=info["impact"],
        recommendation=info["recommendation"],
        lines=lines,
        detector_source="slither",
        weight=SEVERITY_WEIGHTS.get(severity, 0.5),
    )


def analyze_contract(contract_path: Path, contract_id: str, repo_name: str) -> list[Finding]:
    findings: list[Finding] = []

    slither_results = _run_slither(contract_path)
    logger.info(f"Slither found {len(slither_results)} detectors for {contract_id}")

    for raw in slither_results:
        finding = _parse_slither_result(raw, contract_id, str(contract_path), repo_name)
        if finding and finding.is_reportable:
            findings.append(finding)

    custom_findings = run_custom_detectors(contract_path.read_text(), contract_id, str(contract_path), repo_name)
    for f in custom_findings:
        if f.is_reportable:
            findings.append(f)

    findings.sort(key=lambda f: f.weight, reverse=True)
    return findings
