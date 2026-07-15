from langchain_core.tools import tool

# Mock database of security rules and runbooks
MOCK_RULES_DB = {
    "sql injection": [
        "Rule SEC-201: Database injection attacks. Any SQL-like statements (e.g., 'UNION SELECT', 'OR 1=1') "
        "detected in inputs must trigger a CRITICAL alert, database query blocking, and source IP isolation.",
        "Runbook IR-201: SQL injection containment. Immediately lock source IP, review DB logs for data leakage, "
        "and initiate code check to apply prepared statements."
    ],
    "ssh": [
        "Rule SEC-102: Remote SSH policies. External connection requests to port 22 are prohibited. "
        "Legitimate administrative access must transit through internal bastion hosts only.",
        "Rule SEC-105: Bruteforce containment. Over 5 failed authentication attempts from a single IP "
        "within 1 minute requires an automatic firewall drop rule and a HIGH severity alert."
    ],
    "failed login": [
        "Rule SEC-105: Bruteforce containment. Over 5 failed authentication attempts from a single IP "
        "within 1 minute requires an automatic firewall drop rule and a HIGH severity alert."
    ],
    "port scan": [
        "Rule SEC-304: Network scanning detection. Connection attempts to more than 10 closed ports "
        "within 10 seconds indicate active scanning. Flag as MEDIUM severity and trigger traffic logging."
    ]
}

@tool
def search_vector_db(query: str) -> str:
    """
    Search the internal enterprise vector database for security policies, compliance rules,
    or historical incident response runbooks matching the search query.
    """
    q_lower = query.lower()
    matches = []
    
    for keyword, rules in MOCK_RULES_DB.items():
        if keyword in q_lower:
            matches.extend(rules)
            
    if not matches:
        return (
            "No specific security rules or incident runbooks matched. "
            "Apply Standard Guideline SEC-100: Conduct general administrative security log review."
        )
        
    return "\n---\n".join(matches)
