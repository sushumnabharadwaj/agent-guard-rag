import html
import ipaddress
import re
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field, field_validator

def sanitize_string(value: str) -> str:
    """
    Sanitize input string by escaping HTML characters and trimming whitespace.
    Prevents HTML/JS injection and blocked protocols.
    """
    if not isinstance(value, str):
        raise ValueError("Field must be a string value")
    
    stripped = value.strip()
    
    # Block case-insensitive javascript: urls to prevent xss scripting
    sanitized = re.sub(r"(?i)javascript\s*:", "javascript_blocked:", stripped)
    
    # Escape HTML special characters
    return html.escape(sanitized)

class SecurityLog(BaseModel):
    """
    Input schema representing a security log payload to analyze.
    """
    timestamp: datetime = Field(
        ..., 
        description="ISO 8601 formatted timestamp of the log event."
    )
    source_ip: str = Field(
        ..., 
        description="Source IP address of the transaction/request."
    )
    event_type: str = Field(
        ..., 
        min_length=1, 
        max_length=50, 
        description="Type of event: e.g. login_failure, ssh_connect, db_query"
    )
    message: str = Field(
        ..., 
        min_length=1, 
        max_length=2000, 
        description="Raw log event description or payload details."
    )
    user_agent: Optional[str] = Field(
        default=None, 
        max_length=500, 
        description="Optional User Agent string."
    )

    @field_validator("source_ip")
    @classmethod
    def validate_ip_address(cls, v: str) -> str:
        """
        Validates that the source IP address is a valid IPv4 or IPv6 address.
        """
        sanitized_ip = v.strip()
        try:
            ipaddress.ip_address(sanitized_ip)
        except ValueError:
            raise ValueError(f"Invalid IP address format: {v}")
        return sanitized_ip

    @field_validator("event_type", "message", "user_agent", mode="before")
    @classmethod
    def sanitize_inputs(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        sanitized = sanitize_string(v)
        if not sanitized:
            raise ValueError("String value cannot be empty or whitespace only")
        return sanitized

class AgentResponse(BaseModel):
    """
    Structured output schema for the autonomous agent reasoning outcome.
    """
    alert_triggered: bool = Field(
        ..., 
        description="True if the agent flags this log as a malicious attack or high-risk event."
    )
    severity: str = Field(
        ..., 
        description="Risk severity level: LOW, MEDIUM, HIGH, or CRITICAL."
    )
    reasoning: str = Field(
        ..., 
        description="Step-by-step reasoning details explaining the agent's decision."
    )
    steps_executed: List[str] = Field(
        ..., 
        description="List of tools invoked and workflow steps taken by the agent."
    )
    remediation_steps: Optional[str] = Field(
        default=None, 
        description="Recommended action items for security operations center."
    )
