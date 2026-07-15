import logging
import sys
from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware

from app.agent import SecOpsAgent
from app.schemas import SecurityLog, AgentResponse

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout)
    ]
)

logger = logging.getLogger("agent-guard-rag")

# Initialize FastAPI App
app = FastAPI(
    title="Agent Guard RAG API",
    description="Production-grade SecOps AI Agent utilizing tool-calling and RAG capabilities.",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

# Instantiate global SecOpsAgent
agent = SecOpsAgent()

@app.post(
    "/api/v1/analyze",
    response_model=AgentResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze security log with autonomous AI agent",
    description="Receives a security log payload, dynamically runs RAG & threat intel tools, and decides risk."
)
async def analyze_security_log(payload: SecurityLog):
    """
    Submits security log to the agent loop for autonomous reasoning.
    """
    try:
        logger.info(f"Received security log for analysis from IP: {payload.source_ip}")
        result = await agent.analyze_log(payload)
        logger.info(f"Analysis complete. Alert: {result.alert_triggered} | Severity: {result.severity}")
        return result
    except Exception as e:
        logger.exception("Error occurred during security log analysis loop.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"SecOps Agent loop failed: {str(e)}"
        )

@app.get("/health", status_code=status.HTTP_200_OK, summary="Health status check")
async def health_check():
    """
    Standard health check endpoint.
    """
    return {
        "status": "healthy",
        "service": "agent-guard-rag",
        "agent_mode": "Mock" if not agent.enabled else "Active LLM"
    }
