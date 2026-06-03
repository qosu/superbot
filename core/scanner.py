import hashlib
import json
import logging
import re
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

import httpx

from config import (
    GITHUB_TOKEN,
    GITHUB_SEARCH_QUERIES,
    GITHUB_PER_PAGE,
    GITHUB_MAX_PAGES,
)

logger = logging.getLogger("scanner")

GITHUB_API = "https://api.github.com"
HEADERS = {
    "Accept": "application/vnd.github.v3+json",
    "User-Agent": "superbot-bug-bounty/1.0",
}
if GITHUB_TOKEN:
    HEADERS["Authorization"] = f"Bearer {GITHUB_TOKEN}"

_SOLIDITY_EXTS = {".sol"}
_EXCLUDE_PATTERNS = [
    r".*\.t\.sol$",
    r".*(test|mock|script|forge|hardhat).*",
    r".*/test/.*",
    r".*/tests/.*",
    r".*/mocks/.*",
    r".*/scripts/.*",
    r".*/lib/.*",
    r".*/node_modules/.*",
]
_EXCLUDE_REPOS = [
    r".*(examples?|tutorial|demo|hello|learn|beginner|starter).*",
    r".*(openzeppelin|solady|solmate|forge-std).*",
    r".*(audit|audited).*",
]


class ScannedContract:
    def __init__(self, source: str, path: str, repo_full_name: str, repo_url: str,
                 stars: int, pushed_at: str, commit_sha: str):
        self.source = source
        self.path = path
        self.repo_full_name = repo_full_name
        self.repo_url = repo_url
        self.stars = stars
        self.pushed_at = pushed_at
        self.commit_sha = commit_sha
        self.contract_id = hashlib.sha256(
            f"{repo_full_name}:{path}:{commit_sha}".encode()
        ).hexdigest()[:16]

    def save(self, target_dir: Path) -> Path:
        dest = target_dir / f"{self.contract_id}.sol"
        dest.write_text(self.source)
        (target_dir / f"{self.contract_id}.meta.json").write_text(json.dumps({
            "repo": self.repo_full_name,
            "path": self.path,
            "url": self.repo_url,
            "stars": self.stars,
            "pushed_at": self.pushed_at,
            "commit": self.commit_sha,
            "contract_id": self.contract_id,
        }))
        return dest


def _should_skip_file(file_path: str) -> bool:
    lower = file_path.lower()
    if Path(lower).suffix not in _SOLIDITY_EXTS:
        return True
    for pattern in _EXCLUDE_PATTERNS:
        if re.match(pattern, lower, re.IGNORECASE):
            return True
    return False


def _should_skip_repo(repo_name: str) -> bool:
    lower = repo_name.lower()
    for pattern in _EXCLUDE_REPOS:
        if re.match(pattern, lower, re.IGNORECASE):
            return True
    return False


async def search_github_repos(client: httpx.AsyncClient, query: str, page: int = 1) -> dict:
    params = {"q": query, "per_page": GITHUB_PER_PAGE, "page": page, "sort": "updated"}
    url = f"{GITHUB_API}/search/repositories?{urlencode(params)}"
    r = await client.get(url, headers=HEADERS)
    r.raise_for_status()
    return r.json()


async def _get_repo_sol_files(client: httpx.AsyncClient, full_name: str, default_branch: str) -> list[dict]:
    """Get tree listing and return .sol files."""
    url = f"{GITHUB_API}/repos/{full_name}/git/trees/{default_branch}?recursive=1"
    try:
        r = await client.get(url, headers=HEADERS)
        r.raise_for_status()
        tree = r.json().get("tree", [])
    except Exception:
        return []
    return [
        item for item in tree
        if item.get("path", "").endswith(".sol") and item["type"] == "blob"
    ]


async def _fetch_file_content(client: httpx.AsyncClient, full_name: str, file_path: str, ref: str) -> str | None:
    url = f"{GITHUB_API}/repos/{full_name}/contents/{file_path}?ref={ref}"
    try:
        r = await client.get(url, headers=HEADERS)
        r.raise_for_status()
        data = r.json()
        import base64
        return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
    except Exception as e:
        logger.debug(f"Failed fetch {full_name}/{file_path}: {e}")
        return None


async def scan_github(contracts_dir: Path, days_back: int = 3, max_repos: int = 15) -> list[ScannedContract]:
    contracts_dir = Path(contracts_dir)
    contracts_dir.mkdir(parents=True, exist_ok=True)

    since_date = (datetime.utcnow() - timedelta(days=days_back)).strftime("%Y-%m-%d")
    found: list[ScannedContract] = []

    async with httpx.AsyncClient(timeout=30) as client:
        for query_template in GITHUB_SEARCH_QUERIES:
            query = query_template.format(days=since_date)
            logger.info(f"Searching: {query}")

            for page in range(1, GITHUB_MAX_PAGES + 1):
                try:
                    result = await search_github_repos(client, query, page)
                except Exception as e:
                    logger.warning(f"Search failed p{page}: {e}")
                    break

                items = result.get("items", [])
                if not items:
                    break

                for repo in items:
                    if len(found) >= max_repos:
                        break

                    full_name = repo.get("full_name", "")
                    if _should_skip_repo(full_name):
                        continue

                    default_branch = repo.get("default_branch", "main")
                    stars = repo.get("stargazers_count", 0)
                    pushed_at = repo.get("pushed_at", "")

                    sol_files = await _get_repo_sol_files(client, full_name, default_branch)
                    if not sol_files:
                        continue

                    logger.info(f"Repo: {full_name} ({stars}★) — {len(sol_files)} .sol files")

                    for sol_file in sol_files[:5]:
                        file_path = sol_file["path"]
                        if _should_skip_file(file_path):
                            continue

                        source = await _fetch_file_content(
                            client, full_name, file_path, default_branch
                        )
                        if not source or len(source) < 50:
                            continue

                        commit_sha = repo.get("pushed_at", "")  # approximate
                        contract = ScannedContract(
                            source=source,
                            path=file_path,
                            repo_full_name=full_name,
                            repo_url=repo.get("html_url", ""),
                            stars=stars,
                            pushed_at=pushed_at,
                            commit_sha=commit_sha,
                        )
                        contract.save(contracts_dir)
                        found.append(contract)

                time.sleep(2)  # rate limit safety

            if len(found) >= max_repos:
                break

    logger.info(f"Found {len(found)} contracts from GitHub")
    return found
