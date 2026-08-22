# AI-Based Hacking Assistant

LangGraph state-machine OSINT agent with 68+ tools, Kali Linux Docker MCP, attack chains, knowledge graph, and autonomous offensive capabilities.

## Features

- **68+ OSINT Tools** — DNS, WHOIS, port scanning, Shodan, email harvesting, social media, crypto tracing, cloud discovery, vulnerability lookup, certificate monitoring
- **18 Kali Offensive Tools** — Hydra, John the Ripper, Hashcat, SQLmap, Nikto, WhatWeb, Gobuster, Wfuzz, Nmap, SearchSploit, DNSrecon, header injection tests
- **LangGraph State Machine** — 10-node directed graph with orchestrator, recon, web_intel, offensive, validate, cross_ref, risk_assessor, analysis, synthesis
- **Knowledge Graph** — NetworkX-backed entity/relationship store with semantic search, BFS, PageRank, community detection, snapshots
- **Attack Chains** — LLM-planned multi-step tool chains with output forwarding
- **Passive Monitors** — Background DNS, certificate, and port watchers with SQLite alert history
- **REST API** — FastAPI server for programmatic access
- **Web Dashboard** — Flask UI with graph visualization, risk heatmap, entity browser
- **Proxy Support** — Tor/SOCKS5/HTTP proxy for anonymous scanning
- **Report Export** — HTML/PDF reports from knowledge graph data
- **Conversation Memory** — SQLite-backed multi-turn memory

## Quick Start

```bash
# Clone
git clone https://github.com/yourusername/ai_based_hacking.git
cd ai_based_hacking

# Install dependencies
poetry install

# Configure API keys
cp .env.example .env
# Edit .env with your keys (at minimum: OPENAI_API_KEY)

# Run the agent
poetry run python agent.py
```

## Architecture

```
agent.py              — LangGraph state machine + CLI (1090 lines)
tools.py              — 50 OSINT tool definitions
knowledge_graph.py    — Graph-based vector store with embeddings
extractors.py         — 30+ entity extractors with auto-dispatch
analytics.py          — PageRank, attack paths, risk, confidence, hypotheses
chain_engine.py       — Attack chain planning + execution
mcp_bridge.py         — Kali Docker MCP client bridge
proxy.py              — Tor/SOCKS5/HTTP proxy manager
exporter.py           — HTML/PDF report export
monitor.py            — Background DNS/cert/port watchers
wordlist_generator.py — Target-specific wordlist builder
api.py                — FastAPI REST server
dashboard.py          — Flask web dashboard
```

## CLI Commands

### Core
| Command | Description |
|---------|-------------|
| `/new [title]` | Start new conversation |
| `/list` | List saved conversations |
| `/switch <id>` | Switch conversation |
| `/history` | Show conversation history |
| `/quit` | Exit |

### Knowledge Graph
| Command | Description |
|---------|-------------|
| `/graph` | Graph summary |
| `/bfs <entity>` | BFS traversal from entity |
| `/search <query>` | Semantic search |
| `/risk` | Risk assessment |
| `/confidence` | Confidence analysis |
| `/hypotheses` | Generated hypotheses |
| `/pagerank` | PageRank ranking |
| `/attack-paths` | Attack path analysis |
| `/clusters` | Cluster analysis |
| `/quality` | Data quality |
| `/snapshot` | Save graph snapshot |
| `/report` | Generate OSINT report |
| `/heatmap` | Risk heatmap |

### Attack Chains
| Command | Description |
|---------|-------------|
| `/chain <target> [type]` | Run attack chain |
| `/chains` | List chain templates |

### Wordlists
| Command | Description |
|---------|-------------|
| `/wordlist <target>` | Generate password wordlist |
| `/dirlist <target>` | Generate directory wordlist |

### Kali Linux (MCP)
| Command | Description |
|---------|-------------|
| `/kali-connect` | Connect to Kali Docker container |
| `/kali-disconnect` | Disconnect from Kali |
| `/kali-status` | Check container status |
| `/kali-tools` | List Kali tools |

### Monitors
| Command | Description |
|---------|-------------|
| `/watch <target> [type] [interval]` | Start background monitor |
| `/alerts` | Show recent alerts |

### Proxy
| Command | Description |
|---------|-------------|
| `/proxy <type> <host> <port>` | Set proxy (socks5/http/tor) |
| `/proxy-off` | Disable proxy |
| `/proxy-status` | Show proxy status |
| `/proxy-check` | Test proxy |
| `/tor-check` | Check Tor connectivity |

### Export
| Command | Description |
|---------|-------------|
| `/export-html [path]` | Export HTML report |
| `/export-pdf [path]` | Export PDF report |

### Server
| Command | Description |
|---------|-------------|
| `/api` | Start REST API (port 8000) |
| `/dashboard` | Start web dashboard (port 5000) |

## Kali Docker Setup

```bash
# Build the Kali MCP image
sudo systemctl start docker
cd docker/kali-mcp
bash build.sh

# In the agent CLI
/kali-connect
# Now you can use kali_* tools and include "offensive" phase
```

## REST API

```bash
# Start the API
poetry run python -m uvicorn api:app --host 0.0.0.0 --port 8000

# Example requests
curl http://localhost:8000/api/tools
curl -X POST http://localhost:8000/api/scan -d '{"query": "example.com"}'
curl http://localhost:8000/api/graph
curl http://localhost:8000/api/report
```

## API Keys

Copy `.env.example` to `.env` and configure:

| Key | Required | Source |
|-----|----------|--------|
| `OPENAI_API_KEY` | Yes | [OpenAI](https://platform.openai.com) |
| `SERPAPI_API_KEY` | No | [SerpAPI](https://serpapi.com) |
| `SHODAN_API_KEY` | No | [Shodan](https://shodan.io) |
| `HIBP_API_KEY` | No | [HIBP](https://haveibeenpwned.com/API/Key) |
| `GITHUB_TOKEN` | No | [GitHub](https://github.com/settings/tokens) |
| `ETHERSCAN_API_KEY` | No | [Etherscan](https://etherscan.io/apis) |

Tools work without API keys but return limited results.

## Project Structure

```
.
├── agent.py              # Main entry point
├── tools.py              # 50 OSINT tools
├── knowledge_graph.py    # Graph store + embeddings
├── extractors.py         # Entity extraction
├── analytics.py          # Risk, confidence, PageRank
├── chain_engine.py       # Attack chains
├── mcp_bridge.py         # Kali MCP bridge
├── proxy.py              # Proxy management
├── exporter.py           # Report export
├── monitor.py            # Background watchers
├── wordlist_generator.py # Custom wordlists
├── api.py                # REST API
├── dashboard.py          # Web UI
├── docker/
│   └── kali-mcp/         # Kali Docker image
│       ├── Dockerfile
│       ├── mcp_server.py
│       └── build.sh
├── .env.example          # API key template
├── pyproject.toml        # Poetry config
└── osint_agent.ipynb     # Jupyter notebook demos
```

## License

MIT
