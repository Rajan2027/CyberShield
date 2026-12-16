"""Registry of challenges shown on the home page, in a suggested order (easiest first)."""

REGISTRY = [
    {"slug": "sqli", "title": "1. SQL Injection - Login Bypass", "difficulty": "Easy",
     "path": "/challenges/sqli/login"},
    {"slug": "reflected_xss", "title": "2. Reflected XSS - Search Box", "difficulty": "Easy",
     "path": "/challenges/xss/search"},
    {"slug": "stored_xss", "title": "3. Stored XSS - Comments", "difficulty": "Easy",
     "path": "/challenges/xss/comments"},
    {"slug": "idor", "title": "4. IDOR - View Anyone's Orders", "difficulty": "Easy",
     "path": "/challenges/idor/orders/1"},
    {"slug": "auth_bypass", "title": "5. Auth Bypass - Login Logic Flaw", "difficulty": "Medium",
     "path": "/challenges/authbypass/login"},
    {"slug": "privesc", "title": "6. Mass Assignment - Become Admin", "difficulty": "Medium",
     "path": "/challenges/privesc/register"},
    {"slug": "path_traversal", "title": "7. Path Traversal - Report Download", "difficulty": "Medium",
     "path": "/challenges/traversal/report?name=q1.txt"},
    {"slug": "cmd_injection", "title": "8. Command Injection - Ping Tool", "difficulty": "Medium",
     "path": "/challenges/cmdi/ping"},
    {"slug": "ssrf", "title": "9. SSRF - URL Preview", "difficulty": "Hard",
     "path": "/challenges/ssrf/preview"},
    {"slug": "weak_jwt", "title": "10. Weak JWT - Forge Admin Token", "difficulty": "Hard",
     "path": "/challenges/jwt/login"},
]
