# 🛡️ PyGuard: LLM-Verified SAST & SCA Orchestrator

PyGuard is a modular security analysis tool designed to perform Static Application Security Testing (SAST) and Software Composition Analysis (SCA) on Python projects. It uniquely combines traditional pattern-matching engines with Large Language Models (LLMs) to verify vulnerabilities, drastically reducing false positives through context-aware reasoning.

##  Architecture

### System Diagram (Mermaid)

```mermaid
graph TD
    User[User / CLI] --> Orch[Orchestrator]
    
    subgraph Scanners_Plugin_System
        Orch --> Ruff[Ruff Plugin <br/>'Static Linting']
        Orch --> DDF[Deeper-Data-Flow <br/>'Data-Flow Analysis']
        Orch --> OSV[OSV-SCA Plugin <br/>'Dependency Check']
        Orch --> Semgrep[semgrep Plugin <br/>'Static Analysis']
    end

    subgraph Verification_Engine
        Orch --> Context[Context Extractor <br/>'Code Snippet Logic']
        Context --> LLM[LLM Adapter <br/>'OpenAI-Compatible']
        LLM --> LMStudio[LM Studio <br/>'Local LLM API']
    end

    subgraph Data_Layer
        Orch --> JSON[JSON Manager <br/>'Current: JSON <br/>Future: SQL']
    end

    Orch --> Reporter[Reporter <br/>'CLI Table & Summary']
    Reporter --> User
```

### Component Breakdown

1.  **The Orchestrator (The Brain):**
    *   Manages the lifecycle of a scan.
    *   Coordinates the sequence: *Scan $\rightarrow$ Context Extraction $\rightarrow$ LLM Verification $\rightarrow$ Aggregation $\rightarrow$ Reporting*.
    *   Handles the "Secure Score" logic (prioritizing higher security risks).

2.  **The Scanner Registry (The Sensors):**
    *   A plugin-based system where each scanner inherits from a `BaseScanner` Abstract Base Class.
    *   **Ruff:** High-speed linting for syntax and common security patterns.
    *   **Deeper-Data-Flow (DDF):** Deep semantic analysis to track data flow from sources to sinks.
    *   **OSV-SCA:** Checks the project's dependency tree against the Open Source Vulnerability (OSV) database.
    *   **Semgrep:** Static analysis using Semgrep rules.

3.  **The LLM Adapter (The Verifier):**
    *   Communicates with local LLMs via an OpenAI-compatible API (e.g., LM Studio).
    *   **Resilience:** Implements a 3-attempt retry policy for LLM timeouts/errors.
    *   **Intelligence:** Sends the specific code context (50-100 lines) and expects a structured JSON response containing a `verdict`, `reasoning`, and `mitigation`.

4.  **The Data Manager (The Memory):**
    *   Converts all disparate findings (Ruff, DDF, OSV) into a **Unified Finding Schema**.
        *   Currently persists data to a `scan_results.json` file for easy export.

5.  **The Reporter (The Interface):**
    *   Formats findings into a human-readable table in the terminal.
    *   Provides a summary report including "True Positives" vs "False Positives" and an overall security score.

---

##  Unified Finding Schema

To ensure modularity, every vulnerability is converted into this standardized JSON format:

```json
{
  "id": "uuid",
  "source": "ruff | ddf | osv",
  "file_path": "path/to/file.py",
  "line_number": 10,
  "vulnerability_type": "string",
  "raw_message": "The original message from the tool",
  "context_snippet": "The relevant code block",
  "base_cvss": 0.0,
  "verification": {
    "status": "confirmed | false_positive | failed_to_verify",
    "llm_score": 0.0,
    "reasoning": "LLM's explanation",
    "llm_mitigation": "LLM's suggested fix"
  },
  "scanner_mitigation": "The original tool's suggestion"
}
```

---

##  Setup & Instructions

### Prerequisites
- Python 3.10+
- An LLM running locally via **LM Studio** (ensure the Local Server is started and OpenAI-compatible mode is enabled).
- `ruff`, `deeper-data-flow`, and `semgrep` installed in your environment.

### Installation
1. Clone this repository.
2. Navigate to the project directory.
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

### Usage
Run the orchestrator from the terminal:
```bash
python main.py <path_to_your_python_project>
```

---

##  Implementation Roadmap

*Note: You can request coding for any specific sub-point (e.g., "Code 2.1").*

### Phase 1: The Foundation (MVP)
- [x] **1.1** Implement `core/model.py` (Unified Finding schema)
- [x] **1.2** Implement `core/orchestrator.py` (The execution loop)
- [x] **1.3** Implement `utils/file_ops.py` (File discovery & ignore logic)
- [x] **1.4** Implement `scanners/base_scanner.py` (The Abstract Base Class)
- [x] **1.5** Implement `scanners/ruff_plugin.py` (Ruff subprocess wrapper)
- [x] **1.6** Implement `utils/terminal.py` (Basic CLI table output)
- [x] **1.7** Implement `main.py` (CLI entry point)

### Phase 2: Intelligence & Context
- [x] **2.1** Implement `llm/client.py` (API client with 3-retry logic)
- [x] **2.2** Implement `llm/prompt_templates.py` (System prompts for JSON)
- [x] **2.3** Implement `utils/context.py` (Code snippet extraction)
- [x] **2.4** Implement `scanners/osv_sca_plugin.py` (Dependency & OSV API)
- [x] **2.5** Implement `scanners/ddf_plugin.py` (Deeper-Data-Flow wrapper)

### Phase 3: Refinement & UX
- [x] **3.1** Implement `core/scoring.py` (Secure Score reconciliation logic)
- [x] **3.2** Implement `utils/summary.py` (Summary statistics generation)
- [x] **3.3** Upgrade `utils/terminal.py` (Rich-based UI enhancement)

### Phase 4: Scaling & Advanced Features
- [x] **4.1** Implement `scanner/semgrep_plugin.py` (Semgrep for deep SAST)
- [ ] **4.2** Implement `data/json_manager.py` (Persistent JSON/SQL storage)
- [ ] **4.3** Implement FastAPI wrapper (Web Interface layer)
- [ ] **4.4** Implement SQLite support (Data persistence layer)
- [ ] **4.5** Add DAST plugin interface

---

## Design Principles
- **Modularity:** New scanners can be added as plugins without changing the core.
- **Security-First:** Always prioritize the highest risk score found.
- **Resilience:** Handles LLM timeouts and scanner errors gracefully.
- **Verifiability:** Every finding must be accompanied by LLM reasoning.
