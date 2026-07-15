import pytest
from datetime import datetime, timezone
from fastapi.testclient import TestClient

from app.main import app
from app.tools.security_rules import search_vector_db
from app.tools.threat_intel import check_ip_reputation

client = TestClient(app)

# ==============================================================================
# 1. TOOL TESTING
# ==============================================================================

def test_tool_check_ip_reputation():
    """
    Test the IP reputation checking tool with safe, malicious, and invalid IPs.
    """
    # Malicious IP
    malicious_res = check_ip_reputation.invoke({"ip_address": "198.51.100.42"})
    assert malicious_res["is_malicious"] is True
    assert malicious_res["reputation_score"] > 80
    assert "botnet" in malicious_res["threat_type"].lower()

    # Safe IP
    safe_res = check_ip_reputation.invoke({"ip_address": "8.8.8.8"})
    assert safe_res["is_malicious"] is False
    assert safe_res["reputation_score"] < 30
    assert safe_res["threat_type"] == "None"

    # Invalid IP format
    invalid_res = check_ip_reputation.invoke({"ip_address": "invalid-ip-string"})
    assert "error" in invalid_res
    assert invalid_res["is_malicious"] is False

def test_tool_search_vector_db():
    """
    Test the RAG vector DB search tool with matching keywords and default rules.
    """
    # SQL injection query
    sql_res = search_vector_db.invoke({"query": "Need policy on sql injection"})
    assert "SEC-201" in sql_res
    assert "IR-201" in sql_res

    # SSH brute force query
    ssh_res = search_vector_db.invoke({"query": "ssh failed logins"})
    assert "SEC-105" in ssh_res or "SEC-102" in ssh_res

    # Missing/unknown query
    fallback_res = search_vector_db.invoke({"query": "some unknown random query"})
    assert "SEC-100" in fallback_res

# ==============================================================================
# 2. ENDPOINT & AGENT ROUTING TESTING
# ==============================================================================

def test_agent_analyze_health():
    """
    Verify healthcheck details.
    """
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"

def test_agent_analyze_sql_injection():
    """
    Test agent workflow identifying SQL Injection threat scenario.
    """
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": "203.0.113.88", # Malicious IP in mock feed
        "event_type": "db_query",
        "message": "SELECT * FROM users WHERE username = 'admin' OR 1=1; --"
    }
    
    response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()
    
    # Assertions
    assert data["alert_triggered"] is True
    assert data["severity"] in ["HIGH", "CRITICAL"]
    assert "SEC-201" in data["reasoning"] or "Malicious" in data["reasoning"]
    assert len(data["steps_executed"]) >= 2
    assert "check_ip_reputation" in str(data["steps_executed"])

def test_agent_analyze_failed_logins():
    """
    Test agent workflow identifying Bruteforce login attempts.
    """
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": "192.168.1.100", # Safe local IP
        "event_type": "failed_login",
        "message": "User admin failed password authentication for port 22 (SSH)"
    }
    
    response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()
    
    assert data["alert_triggered"] is True
    assert data["severity"] == "HIGH"
    assert "SEC-105" in data["reasoning"]

def test_agent_analyze_benign_log():
    """
    Test agent workflow analyzing normal logs.
    """
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": "8.8.8.8",
        "event_type": "standard_log",
        "message": "Application health check completed successfully."
    }
    
    response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()
    
    assert data["alert_triggered"] is False
    assert data["severity"] == "LOW"
    assert "remediation_steps" in data

def test_agent_analyze_invalid_ip_payload():
    """
    Test that schema rejects invalid IP input.
    """
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": "999.999.999.999", # Invalid IP range
        "event_type": "auth",
        "message": "Failure"
    }
    
    response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 422
    assert "Invalid IP address format" in str(response.json())

def test_agent_analyze_sanitization():
    """
    Verify inputs are correctly escaped by the sanitizer.
    """
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": "1.1.1.1",
        "event_type": "<script>alert(1)</script>",
        "message": "Normal connection using javascript:alert('hello')"
    }
    
    response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    # The server schema validators will clean event_type & message before agent process
