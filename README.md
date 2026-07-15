# Agent Guard RAG

Agent Guard RAG is a modular, production-grade autonomous Security Operations (SecOps) AI Agent built in Python using **FastAPI**, **LangChain-Core**, and **Pydantic v2**. 

The system leverages structured tool calling to dynamically check internal vector databases (RAG) and query IP threat intelligence feeds to analyze and flag malicious system logs.

---

## Agentic Loop Architecture

The agent operates as a stateful reasoning loop:

```mermaid
graph TD
    A[Security Log Input] --> B[System Instructions + Log Context]
    B --> C{LLM Invocation}
    C -->|Requests Tool Call| D[Identify Tool name & Arguments]
    D --> E{Tool Match}
    E -->|check_ip_reputation| F[Threat Intel Lookup]
    E -->|search_vector_db| G[RAG Vector DB Search]
    F --> H[Append ToolResult as ToolMessage]
    G --> H
    H --> C
    C -->|No More Tool Calls| I[Synthesize Report into Structured Output]
    I --> J[Return AgentResponse Schema]
```

1. **Input Payload**: The agent is triggered via the `/api/v1/analyze` endpoint with a JSON `SecurityLog` entry.
2. **Analysis Initialization**: System instructions configure the LLM to behave as a SecOps Agent and bind available tools (`check_ip_reputation` and `search_vector_db`).
3. **Reasoning Loop**:
   - The LLM parses the event message and metadata to decide if it requires external context.
   - If there is a source IP, it triggers `check_ip_reputation`.
   - If SQL commands, credential failures, or port scans are mentioned, it calls `search_vector_db` to fetch applicable policies/runbooks.
   - Tool execution returns structured outputs, which are appended back into the context as `ToolMessage` instances.
4. **Structured Assessment**: Once all tool context is gathered, the agent calls the LLM with `.with_structured_output(AgentResponse)` to guarantee a valid, sanitized JSON response.

---

## Directory Structure

```text
agent-guard-rag/
├── app/
│   ├── __init__.py
│   ├── main.py            # FastAPI app & routing
│   ├── config.py          # Pydantic BaseSettings loading configs
│   ├── agent.py           # Core agent tool-calling loop (Real & Mock modes)
│   ├── schemas.py         # Pydantic v2 data models & sanitizers
│   └── tools/
│       ├── __init__.py    # Exports security tools list
│       ├── security_rules.py  # Mock RAG security rules search tool
│       └── threat_intel.py    # IP reputation intelligence tool
├── tests/
│   ├── __init__.py
│   └── test_agent.py      # Automated tests for tools and mock agent loop
├── Dockerfile             # Multi-stage production container build
├── docker-compose.yml     # Service configuration and port mapping
├── requirements.txt       # Hardened python packages list
└── README.md              # Documentation & guides
```

---

## Setup and Running with Docker Compose

Ensure Docker and Docker Compose are installed. 

### Running in Offline Mock Mode
By default, the agent runs in `mock` mode to run locally without LLM API keys:

```bash
docker compose up --build
```

### Running with Gemini or OpenAI
If you wish to run the agent with live LLM integrations, pass your API keys into the environment and set the `LLM_PROVIDER`:

```bash
# Set environment variables (Linux/macOS)
export GEMINI_API_KEY="your-gemini-key"
# Or on Windows PowerShell:
# $env:GEMINI_API_KEY="your-gemini-key"

# Edit docker-compose.yml or run overriding the environment:
docker compose run -e LLM_PROVIDER=google -e GEMINI_API_KEY=$GEMINI_API_KEY -p 8000:8000 agent-api
```

Once running, endpoints are accessible at [http://localhost:8000](http://localhost:8000).

---

## Example Input/Output Trace

### Payload Submitted (POST `/api/v1/analyze`)
```json
{
  "timestamp": "2026-07-15T12:00:00Z",
  "source_ip": "203.0.113.88",
  "event_type": "db_query",
  "message": "SELECT * FROM administrators WHERE id = 1 UNION SELECT ALL FROM credit_cards; --"
}
```

### Agent Reasoned Traces (`steps_executed`)
1. `Invoked tool check_ip_reputation with args: {'ip_address': '203.0.113.88'}`
   - *Result*: `{ "is_malicious": true, "threat_type": "Distributed SQL injection scanner" }`
2. `Invoked tool search_vector_db with args: {'query': 'db query'}`
   - *Result*: `"Rule SEC-201: Database injection attacks. Any SQL-like statements detected in inputs must trigger a CRITICAL alert..."`

### Structured Response Output
```json
{
  "alert_triggered": true,
  "severity": "CRITICAL",
  "reasoning": "Source IP 203.0.113.88 is flagged as malicious in Threat Intel: Distributed SQL injection scanner. Security rule SEC-201 triggered: Potential Database Injection detected. (Analyzed via Local SecOps RulesEngine).",
  "steps_executed": [
    "Invoked tool check_ip_reputation with args: {'ip_address': '203.0.113.88'}",
    "Invoked tool search_vector_db with args: {'query': 'db query'}"
  ],
  "remediation_steps": "Quarantine the source IP, lock database access, and inspect query logs for leakages."
}
```

---

## Running the Unit Tests

Execute the test suite locally:

```bash
# 1. Create a python virtual environment
python -m venv venv
source venv/Scripts/activate  # On Windows: venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run Pytest suite
pytest -v
```
