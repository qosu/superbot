# Superbot

Autonomous bug bounty hunter for DeFi smart contracts. Continuously scans GitHub for new Solidity contracts, runs static analysis, and submits findings to Immunefi, Sherlock, and Cantina.

## Pipeline

```
GitHub Search + Protocol Watchlist
        │
   Scanner — fetches Solidity source for contracts with ≥N stars, last pushed ≤D days
        │
   Analyzer — Slither static analysis (22 vulnerability detectors)
        │
   Reporter — generates structured finding reports by severity
        │
   Submitter — auto-submits High/Medium findings to bug bounty platforms
        │
   Telegram Bot — real-time alerts and manual scan commands
```

## Quickstart

```bash
git clone https://github.com/qosu/superbot.git
cd superbot
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Requires: Slither installed (pip install slither-analyzer)
# Requires: solc installed (solc-select install latest && solc-select use latest)

cp .env.example .env
# Edit .env with your tokens

# Single scan cycle
python main.py --once

# Run continuously with Telegram bot
python main.py --continuous

# Show lifetime submission stats
python main.py --stats
```

## Configuration

All configuration is via environment variables (`.env` file, never committed):

| Variable | Description |
|---|---|
| `SUPERBOT_TG_TOKEN` | Telegram bot token from @BotFather |
| `SUPERBOT_CHAT_ID` | Telegram chat ID to receive alerts |
| `GITHUB_TOKEN` | GitHub PAT for higher API rate limits |
| `ETHERSCAN_API_KEY` | Etherscan key for contract verification |
| `IMMUNEFI_API_KEY` | Immunefi API key for submission |
| `SUPERBOT_WALLET` | Public wallet address for bounty rewards |
| `SUPERBOT_INTERVAL` | Hours between scan cycles (default: 6) |
| `SUPERBOT_DAYS_BACK` | Days back to search for new contracts (default: 3) |
| `SUPERBOT_MAX_REPOS` | Max contracts to analyze per cycle (default: 10) |
| `SUPERBOT_MIN_STARS` | Minimum GitHub stars threshold (default: 50) |

## Protocol Watchlist

30 DeFi protocols with active bug bounty programs, scanned every cycle:

Aave, Compound, MakerDAO, Lido, Uniswap, Curve, Balancer, Yearn, Convex, Frax, GMX, Synthetix, Chainlink, 1inch, PancakeSwap, EigenLayer, Ether.fi, Renzo, Pendle, Ethena, Morpho, Safe, Wormhole, LayerZero, Across, Socket, SushiSwap, Venus, Kelp DAO, Polymer

Max bounties range from $5K (Convex) to $25M (LayerZero).

## Vulnerability Detectors

Slither detectors configured (22 total):

| Severity | Detectors |
|---|---|
| High | `reentrancy-eth`, `arbitrary-send-erc20`, `arbitrary-send-eth`, `controlled-delegatecall` |
| Medium | `reentrancy-no-eth`, `unchecked-lowlevel`, `incorrect-equality`, `unchecked-transfer`, `divide-before-multiply`, `weak-prng`, `shadowing-state`, `locked-ether`, `tx-origin` |
| Low/Info | `reentrancy-benign`, `reentrancy-events`, `uninitialized-state`, `erc721-interface`, `erc20-interface`, `storage-array`, `unused-return`, `timestamp`, `assembly`, `pragma`, `solc-version` |

## Repository Structure

```
.
├── main.py                 # Entrypoint: argparse, asyncio wiring
├── bot.py                  # Telegram bot: /scan, /status, /findings commands
├── config.py               # All config from environment variables
├── requirements.txt
├── superbot.service        # systemd unit file
├── .env.example            # Environment variable template
└── core/
    ├── scanner.py          # GitHub search + watchlist fetcher
    ├── analyzer.py         # Slither runner, Finding dataclass, detector map
    ├── orchestrator.py     # Scan pipeline coordinator
    ├── patterns.py         # Custom vulnerability pattern matchers
    ├── reporter.py         # Report generation and persistence
    └── submitter.py        # Immunefi/Sherlock/Cantina submission client
```

## systemd

```bash
cp superbot.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now superbot
journalctl -u superbot -f
```

## License

MIT
