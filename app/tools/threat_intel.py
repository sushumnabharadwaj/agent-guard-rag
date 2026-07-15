import ipaddress
from langchain_core.tools import tool

# Mock known malicious IPs/ranges for threat simulation
KNOWN_MALICIOUS_IPS = {
    "198.51.100.42": {
        "reputation_score": 92,
        "is_malicious": True,
        "threat_type": "Brute-force source & command-and-control botnet node",
    },
    "203.0.113.88": {
        "reputation_score": 85,
        "is_malicious": True,
        "threat_type": "Distributed SQL injection scanner",
    }
}

@tool
def check_ip_reputation(ip_address: str) -> dict:
    """
    Query threat intelligence database to check the security reputation of a source IP address.
    Returns malicious status, reputation score, and threat type details.
    """
    clean_ip = ip_address.strip()
    
    # Basic validation
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError:
        return {
            "ip": clean_ip,
            "error": "Invalid IP address format.",
            "reputation_score": 0,
            "is_malicious": False,
            "threat_type": "Unknown"
        }
        
    # Check mock database
    if clean_ip in KNOWN_MALICIOUS_IPS:
        record = KNOWN_MALICIOUS_IPS[clean_ip]
        return {
            "ip": clean_ip,
            "reputation_score": record["reputation_score"],
            "is_malicious": record["is_malicious"],
            "threat_type": record["threat_type"],
            "source": "ThreatIntelMockAPI"
        }
        
    # Default mock result (safe IP)
    # Simulate a dynamic score based on the IP octet for variance
    last_octet = int(clean_ip.split(".")[-1]) if "." in clean_ip else 0
    score = (last_octet % 20) + 5  # Score between 5 and 24
    
    return {
        "ip": clean_ip,
        "reputation_score": score,
        "is_malicious": False,
        "threat_type": "None",
        "source": "ThreatIntelMockAPI"
    }
