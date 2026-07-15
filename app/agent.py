import json
import logging
from typing import List
from langchain_core.messages import SystemMessage, HumanMessage, AIMessage, ToolMessage
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_openai import ChatOpenAI

from app.config import settings
from app.schemas import SecurityLog, AgentResponse
from app.tools import tools, search_vector_db, check_ip_reputation

logger = logging.getLogger("agent-guard-rag")

class SecOpsAgent:
    """
    Autonomous SecOps Agent that orchestrates tool calling (RAG & Threat Intel)
    to analyze security log payloads.
    """
    
    def __init__(self):
        self.provider = settings.LLM_PROVIDER.lower()
        self.enabled = self.provider in ["google", "openai"]
        
        # Verify credentials if enabled
        if self.provider == "google" and not settings.GEMINI_API_KEY:
            logger.warning("GEMINI_API_KEY is missing. Falling back to Mock agent mode.")
            self.enabled = False
        elif self.provider == "openai" and not settings.OPENAI_API_KEY:
            logger.warning("OPENAI_API_KEY is missing. Falling back to Mock agent mode.")
            self.enabled = False
            
        if self.enabled:
            logger.info(f"Initializing real Agent using {self.provider} ({settings.MODEL_NAME})...")
            if self.provider == "google":
                self.llm = ChatGoogleGenerativeAI(
                    model=settings.MODEL_NAME,
                    google_api_key=settings.GEMINI_API_KEY,
                    temperature=0.0
                )
            else:
                self.llm = ChatOpenAI(
                    model=settings.MODEL_NAME,
                    openai_api_key=settings.OPENAI_API_KEY,
                    temperature=0.0
                )
            
            # Bind tools and target structured schema output
            self.llm_with_tools = self.llm.bind_tools(tools)
            self.structured_llm = self.llm.with_structured_output(AgentResponse)
        else:
            logger.info("Initializing Agent in Mock Mode...")

    async def analyze_log(self, log: SecurityLog) -> AgentResponse:
        """
        Runs the autonomous agentic decision loop on the log.
        """
        if self.enabled:
            return await self._run_real_agent(log)
        else:
            return await self._run_mock_agent(log)

    async def _run_real_agent(self, log: SecurityLog) -> AgentResponse:
        """
        Executes the autonomous loop using a real LLM and tool calling.
        """
        log_json = log.model_dump_json(indent=2)
        
        system_instructions = (
            "You are a Senior Security Operations Center (SOC) Autonomous AI Agent.\n"
            "Your task is to analyze the security log provided by the user and determine if it represents a threat.\n\n"
            "You have access to two tools:\n"
            "1. `check_ip_reputation(ip_address: str)`: Checks if a source IP is malicious.\n"
            "2. `search_vector_db(query: str)`: Retrieves security policies, rules, and runbooks.\n\n"
            "Instructions:\n"
            "- If there is a source IP in the log, ALWAYS run `check_ip_reputation`.\n"
            "- If the log message mentions events like failures, SQL queries, connections, or scans, "
            "run `search_vector_db` using relevant keywords to fetch corresponding rules.\n"
            "- Perform all necessary tool invocations in parallel or sequence.\n"
            "- Once all tool results are fetched, synthesize a final report. "
            "Your final output MUST follow the AgentResponse schema structure."
        )

        messages = [
            SystemMessage(content=system_instructions),
            HumanMessage(content=f"Analyze this security log:\n{log_json}")
        ]
        
        steps_executed = []
        max_iterations = 5
        
        for iteration in range(max_iterations):
            logger.info(f"Agent Loop Iteration {iteration + 1}")
            # Call the LLM with tool capabilities
            response = self.llm_with_tools.invoke(messages)
            
            if response.tool_calls:
                # Add tool invocation requests to message history
                messages.append(response)
                
                # Execute tool requests dynamically
                for tool_call in response.tool_calls:
                    name = tool_call["name"]
                    args = tool_call["args"]
                    call_id = tool_call["id"]
                    
                    steps_executed.append(f"Invoked tool {name} with args: {args}")
                    logger.info(f"Running tool {name} with arguments {args}")
                    
                    # Resolve tool execution
                    if name == "check_ip_reputation":
                        result = check_ip_reputation.invoke(args)
                    elif name == "search_vector_db":
                        result = search_vector_db.invoke(args)
                    else:
                        result = f"Error: Tool {name} not found."
                        
                    # Append result message
                    messages.append(
                        ToolMessage(content=json.dumps(result), tool_call_id=call_id)
                    )
            else:
                # No more tool calls; the agent is ready to summarize
                break
                
        # Invoke LLM to format the accumulated conversation into the target schema
        logger.info("Structuring final agent assessment report...")
        final_assessment = self.structured_llm.invoke(messages)
        final_assessment.steps_executed = steps_executed
        
        return final_assessment

    async def _run_mock_agent(self, log: SecurityLog) -> AgentResponse:
        """
        Executes a deterministic rule-based agent loop simulating the tool-calling logic.
        Allows offline, fast testing without API keys.
        """
        steps_executed = []
        
        # 1. Simulate: Check IP reputation
        steps_executed.append(f"Invoked tool check_ip_reputation with args: {{'ip_address': '{log.source_ip}'}}")
        ip_result = check_ip_reputation.invoke({"ip_address": log.source_ip})
        
        # 2. Simulate: RAG query lookup in vector DB
        # Build vector search terms from event type or message
        search_terms = log.event_type.replace("_", " ")
        steps_executed.append(f"Invoked tool search_vector_db with args: {{'query': '{search_terms}'}}")
        rag_result = search_vector_db.invoke({"query": search_terms})
        
        # Synthesize results
        is_ip_malicious = ip_result.get("is_malicious", False)
        is_rag_matched = "Rule SEC-" in rag_result
        
        alert_triggered = False
        severity = "LOW"
        reasoning_parts = []
        remediation = None
        
        # Check specific threat matches
        if is_ip_malicious:
            alert_triggered = True
            severity = "HIGH"
            reasoning_parts.append(
                f"Source IP {log.source_ip} is flagged as malicious in Threat Intel: "
                f"{ip_result.get('threat_type')}."
            )
            remediation = f"Block source IP {log.source_ip} at the firewall level immediately."
            
        if is_rag_matched:
            # Check if security rules suggest raising alerts
            if "CRITICAL" in rag_result or "critical" in log.message.lower() or "sql" in log.message.lower():
                alert_triggered = True
                severity = "CRITICAL"
                reasoning_parts.append("Security rule SEC-201 triggered: Potential Database Injection detected.")
                remediation = "Quarantine the source IP, lock database access, and inspect query logs for leakages."
            elif "failed" in log.message.lower() or "bruteforce" in rag_result:
                alert_triggered = True
                severity = "HIGH"
                reasoning_parts.append("Security rule SEC-105 triggered: Excessive authentication failures detected.")
                remediation = f"Enforce temporary IP ban on {log.source_ip} and prompt user to reset password."
            elif "scan" in rag_result:
                alert_triggered = True
                severity = "MEDIUM"
                reasoning_parts.append("Security rule SEC-304 triggered: Network mapping / scanning patterns detected.")
                remediation = "Log all port connection attempts and monitor network ingress."
        
        if not alert_triggered:
            reasoning_parts.append("The event log details do not match any known malicious IP profiles or specific threat-vector rules.")
            remediation = "No immediate remediation required. Standard background log archival."
            
        return AgentResponse(
            alert_triggered=alert_triggered,
            severity=severity,
            reasoning=" ".join(reasoning_parts) + f" (Analyzed via Local SecOps RulesEngine).",
            steps_executed=steps_executed,
            remediation_steps=remediation
        )
