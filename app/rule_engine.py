import re
from typing import List, Dict, Any
from urllib.parse import urlparse

# Regular expressions
# Note: captures standard http/https/www URLs as well as raw domain paths like bit.ly/abc or wa.me/xyz
URL_REGEX = re.compile(
    r'(https?://[^\s<>"]+|www\.[^\s<>"]+|\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,6}/[^\s<>"]*(?:\b|/))', 
    re.IGNORECASE
)
IP_IN_URL_REGEX = re.compile(r'https?://(?:\d{1,3}\.){3}\d{1,3}', re.IGNORECASE)
PHONE_REGEX = re.compile(r'\b(?:\+91)?[6-9]\d{9}\b|\b\d{10}\b')

# Shortener domains
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "rebrand.ly", "is.gd", 
    "buff.ly", "cutt.ly", "tiny.cc", "shorturl.at", "bit.do", "t.ly", "wa.me"
}

# Suspicious TLDs commonly used in phishing
SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "info", "loan", "work", "bid", "click", "faith", 
    "gq", "cf", "tk", "ml", "ga", "date", "men", "win", "stream", "racing"
}

# Trusted domains list to prevent false positives on legitimate brands
TRUSTED_DOMAINS = {
    "google.com", "flipkart.com", "amazon.com", "amazon.in", "paytm.com", 
    "phonepe.com", "bhimupi.org.in", "irctc.co.in", "hdfcbank.com", 
    "icicibank.com", "sbi.co.in", "onlinesbi.sbi", "axisbank.com", 
    "kotak.com", "netflix.com", "spotify.com", "microsoft.com", 
    "apple.com", "github.com", "linkedin.com", "twitter.com", 
    "facebook.com", "instagram.com", "whatsapp.com", "zoho.com",
    "google.co.in", "invoice.com"
}

# Urgency and fear words (including Hinglish)
URGENCY_KEYWORDS = [
    r"\burgent(ly)?\b",
    r"\bimmediate(ly)? action\b",
    r"\bact now\b",
    r"\baccount (suspended|locked|blocked|restricted|disabled)\b",
    r"\bunauthorized (access|entry|login|charge|transaction)\b",
    r"\bexpires? (soon|in \d+ (hour|minute|day))\b",
    r"\bwithin \d+ hours?\b",
    r"\bfinal notice\b",
    r"\bsecurity (alert|breach|threat|compromised)\b",
    r"\bverify your account\b",
    r"\baction required\b",
    r"\bavoid fees\b",
    # Hinglish equivalents
    r"\bblock ho( gay[aa]| jayega)\b",
    r"\bcut ho\b",
    r"\bdisconnect(ed)?\b",
    r"\bdisconnect tonight\b",
    r"\bimmediately\b",
    r"\bhelpline number\b",
    r"\bcomplaint department\b",
]

# Sensitive info extraction (including Hinglish)
SENSITIVE_INFO_KEYWORDS = [
    r"\bpasswords?\b",
    r"\bpin(code)?\b",
    r"\botp\b",
    r"\bone-time passcode\b",
    r"\bverification code\b",
    r"\bcredit card( number)?\b",
    r"\bcvv\b",
    r"\bcvc\b",
    r"\bcard expiry\b",
    r"\bcard number\b",
    r"\bsocial security number\b",
    r"\bssn\b",
    r"\bbank account\b",
    r"\brouting number\b",
    r"\blogin credentials\b",
    r"\bmother's maiden name\b",
    # Hinglish/Additional
    r"\bkyc (update|verify|complete)\b",
    r"\bpan card\b",
    r"\bnetbanking\b",
]

# High-risk phishing bait keywords (including Hinglish)
BAIT_KEYWORDS = [
    r"\bfree (gift|reward|money|iphone|ipad|cash|voucher)\b",
    r"\blottery winner\b",
    r"\blottery (mili|milla|jeet)\b",
    r"\bclaimed? your prize\b",
    r"\byou won\b",
    r"\bclaims? reward\b",
    r"\bdeposit of \$\d+ is waiting\b",
    r"\brefund available\b",
    # Hinglish/Additional
    r"\bdouble (your|our) money\b",
    r"\bguaranteed scheme\b",
    r"\bevery day earn\b",
    r"\bmake money online\b",
    r"\bgift (voucher|card|coupon)\b",
    r"\bcongratulations?\b",
    r"\bclaim (coupon|voucher|reward|prize)\b",
    r"\b(25|50) lakh\b",
]

def extract_urls(text: str) -> List[str]:
    """Helper to extract all URLs from text."""
    urls = URL_REGEX.findall(text)
    # Standardize links prefixing with http/https
    standard_urls = []
    for url in urls:
        if url.startswith(("http://", "https://")):
            standard_urls.append(url)
        elif url.lower().startswith("www."):
            standard_urls.append(f"http://{url}")
        else:
            # Domain-first (e.g. bit.ly/xxx), standardise as http://
            standard_urls.append(f"http://{url}")
    return standard_urls

def is_url_trusted(url: str) -> bool:
    """Check if the URL belongs to a trusted domain."""
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        if ":" in domain:
            domain = domain.split(":")[0]
        if domain.startswith("www."):
            domain = domain[4:]
        
        return domain in TRUSTED_DOMAINS or any(domain.endswith("." + td) for td in TRUSTED_DOMAINS)
    except Exception:
        return False

def analyze_url(url: str) -> List[str]:
    """Analyze a single URL for phishing indicators."""
    reasons = []
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        if ":" in domain:
            domain = domain.split(":")[0]
        if domain.startswith("www."):
            domain = domain[4:]
            
        # Check IP address as hostname
        if IP_IN_URL_REGEX.match(url):
            reasons.append(f"Uses numerical IP address in URL: '{domain}'")
            
        # Check URL shorteners
        if domain in SHORTENER_DOMAINS or any(domain.endswith("." + d) for d in SHORTENER_DOMAINS):
            reasons.append(f"Uses a link shortener service: '{domain}'")
            
        # Check suspicious TLDs
        parts = domain.split('.')
        if len(parts) > 1:
            tld = parts[-1]
            if tld in SUSPICIOUS_TLDS:
                reasons.append(f"Uses a suspicious top-level domain: '.{tld}'")
                
        # Check for phishing keywords inside URL
        suspicious_url_keywords = ["login", "verify", "secure", "update", "banking", "signin", "account"]
        for kw in suspicious_url_keywords:
            if kw in url.lower() and not is_url_trusted(url):
                reasons.append(f"URL path/domain contains a suspicious keyword: '{kw}'")
                
    except Exception:
        # If parsing fails, tag it as suspicious structure
        reasons.append(f"Malformed or suspicious URL structure: '{url}'")
        
    return reasons

def check_rules(message: str) -> Dict[str, Any]:
    """
    Main rule checking entry point.
    Returns:
        dict: {
            "verdict": "phishing" | "suspicious" | "safe",
            "score": float (0.0 to 1.0),
            "reasons": List[str],
            "all_urls_trusted": bool
        }
    """
    reasons = []
    text_lower = message.lower()
    
    # 1. URL Analysis
    urls = extract_urls(message)
    num_urls = len(urls)
    all_urls_trusted = False
    
    if num_urls > 0:
        reasons.append(f"Message contains {num_urls} URL(s)")
        trusted_status = []
        for url in urls:
            url_reasons = analyze_url(url)
            reasons.extend(url_reasons)
            trusted_status.append(is_url_trusted(url))
        all_urls_trusted = all(trusted_status)
        if all_urls_trusted:
            reasons.append("All URL(s) belong to highly trusted domains.")
            
    # 2. Urgency Detection
    urgency_hits = []
    for pattern in URGENCY_KEYWORDS:
        if re.search(pattern, text_lower):
            match = re.search(pattern, text_lower).group()
            urgency_hits.append(match)
            
    if urgency_hits:
        urgency_str = ", ".join(f'"{h}"' for h in urgency_hits)
        reasons.append(f"Contains urgency/fear language: {urgency_str}")
        
    # 3. Sensitive Information Inquiries
    sensitive_hits = []
    for pattern in SENSITIVE_INFO_KEYWORDS:
        if re.search(pattern, text_lower):
            match = re.search(pattern, text_lower).group()
            sensitive_hits.append(match)
            
    if sensitive_hits:
        sensitive_str = ", ".join(f'"{h}"' for h in sensitive_hits)
        reasons.append(f"Requests sensitive information: {sensitive_str}")
        
    # 4. Bait Checks
    bait_hits = []
    for pattern in BAIT_KEYWORDS:
        if re.search(pattern, text_lower):
            match = re.search(pattern, text_lower).group()
            bait_hits.append(match)
            
    if bait_hits:
        bait_str = ", ".join(f'"{h}"' for h in bait_hits)
        reasons.append(f"Contains bait/lottery language: {bait_str}")

    # 1.5 Phone/Helpline number detection
    phone_hits = PHONE_REGEX.findall(message)
    if phone_hits:
        reasons.append(f"Contains phone number / helpline number: {', '.join(phone_hits)}")

    # Determine Verdict and Score
    score = 0.0
    
    # URL flags add heavily to risk
    url_risk_count = len([r for r in reasons if "IP" in r or "shortener" in r or "domain: '." in r or "contains a suspicious keyword" in r])
    
    if num_urls > 0:
        if all_urls_trusted:
            # Trusted URLs are safe by default, only get score if they contain active threats
            # No base penalty for being a URL
            pass
        else:
            # Base penalty for untrusted URL presence
            score += 0.4 + (0.1 * min(url_risk_count, 3)) # Max 0.7 from URL issues alone
            
        # URL + Urgency or URL + Sensitive is highly indicative of Phishing
        if urgency_hits:
            score += 0.2 if all_urls_trusted else 0.3
        if sensitive_hits:
            score += 0.25 if all_urls_trusted else 0.3
        if bait_hits:
            score += 0.15 if all_urls_trusted else 0.20
    else:
        # No URL, but could be suspicious due to words (e.g. credential requests, lottery winnings via text)
        if sensitive_hits:
            # critical credentials are higher risk (OTP, PIN, Password)
            critical = [h for h in sensitive_hits if any(w in h for w in ["otp", "pin", "password", "cvv", "passcode"])]
            if critical:
                score += 0.65
            else:
                score += 0.30
        if urgency_hits:
            score += 0.15
        if bait_hits:
            score += 0.25
            
        # Phone call redirection scam (smishing without URL but requesting a spoof call)
        if phone_hits and (urgency_hits or sensitive_hits or bait_hits):
            score += 0.35
            
    # Cap score between 0.0 and 1.0
    score = min(max(score, 0.0), 1.0)
    
    # Classify verdict based on risk score
    if score >= 0.7:
        verdict = "phishing"
    elif score >= 0.3:
        verdict = "suspicious"
    else:
        verdict = "safe"
        if not reasons:
            reasons.append("No suspicious indicators found.")
            
    return {
        "verdict": verdict,
        "score": round(score, 2),
        "reasons": reasons,
        "all_urls_trusted": all_urls_trusted
    }

