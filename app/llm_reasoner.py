import json
import logging
from openai import AsyncOpenAI
from app.config import settings

logger = logging.getLogger("phishing_bot.llm_reasoner")

# Lazily initialized OpenAI client
async_client = None

def get_openai_client() -> AsyncOpenAI:
    global async_client
    if async_client is not None:
        return async_client
    
    api_key = settings.OPENAI_API_KEY
    if not api_key or api_key == "mock_key" or "your_" in api_key.lower():
        logger.warning("OpenAI API key is missing or set to a mock value. OpenAI reasoning was skipped.")
        return None
    
    try:
        async_client = AsyncOpenAI(api_key=api_key)
        return async_client
    except Exception as e:
        logger.error(f"Error initializing AsyncOpenAI client: {e}")
        return None

async def explain_with_llm(message: str, score: float, reasons: list) -> dict:
    """
    Generate explanation and advice for a message.
    Calls OpenAI if a valid API key is present and working, otherwise falls back
    gracefully to static heuristic reasoning.
    
    Returns:
        dict: {"why": str, "advice": str, "source": str}
    """
    client = get_openai_client()
    if not client:
        # Graceful fallback when no key is set or key is mock
        return generate_heuristic_explanation(message, score, reasons)
        
    system_prompt = (
        "You are an expert security assistant specializing in detecting and explaining phishing, spam, and scams. "
        "Your task is to analyze the provided message and return a JSON object with two fields:\n"
        "1. 'why': A concise, one-sentence natural language explanation of why the message is suspicious. "
        "Mention specific indicators like prompt urgency, link shorteners, spelling, spelling errors, bait, request for credentials, etc. Do not include markdown formatting.\n"
        "2. 'advice': A brief, actionable piece of advice (1-2 sentences) instructing the user what to do next.\n\n"
        "Return ONLY a valid JSON object matching this structure:\n"
        '{"why": "Why explanation.", "advice": "Advice explanation."}'
    )
    
    user_prompt = (
        f"Message to analyze: '{message}'\n"
        f"Draft Phishing Score: {score}\n"
        f"Detected Indicators: {', '.join(reasons) if reasons else 'None'}"
    )
    
    try:
        response = await client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            response_format={"type": "json_object"},
            max_tokens=250,
            temperature=0.3,
            timeout=5.0
        )
        
        content = response.choices[0].message.content
        data = json.loads(content)
        if "why" in data and "advice" in data:
            return {
                "why": data["why"],
                "advice": data["advice"],
                "source": "llm"
            }
        else:
            raise KeyError("JSON missing 'why' or 'advice'")
            
    except Exception as e:
        logger.error(f"OpenAI explanation generation failed: {e}. Falling back to heuristic reasoning.")
        return generate_heuristic_explanation(message, score, reasons)

def generate_heuristic_explanation(message: str, score: float, reasons: list) -> dict:
    """
    Fallback mechanism that maps static reasons to a cohesive natural language explanation.
    """
    whys = []
    advices = []
    
    reasons_str = " ".join(reasons).lower()
    
    has_urgency = any(x in reasons_str for x in ["urgency", "fear", "immediate", "suspension", "locked", "expire"])
    has_sensitive = any(x in reasons_str for x in ["sensitive", "credential", "password", "pin", "otp", "cvv", "card"])
    has_url = any(x in reasons_str for x in ["url", "link", "shortener", "domain", "ip address"])
    has_bait = any(x in reasons_str for x in ["bait", "lottery", "win", "free", "reward", "prize"])
    
    if has_urgency:
        whys.append("urges immediate action or uses high-pressure alert tactics")
    if has_sensitive:
        whys.append("requests extremely sensitive verification information (like a PIN, OTP, CVV, or passwords)")
    if has_url:
        whys.append("contains suspicious web links or URL shorteners to obscure its final destination")
    if has_bait:
        whys.append("uses lottery winnings, free rewards, or prizes as bait to lure you")
        
    if not whys:
        if score >= 0.7:
            whys.append("mimics the structure and high-risk signature of phishing scams")
        elif score >= 0.3:
            whys.append("displays characteristics commonly found in spam or unsolicited commercial messages")
        else:
            whys.append("does not contain any suspicious indicators typical of phishing content")
            
    why_text = "This message " + ", ".join(whys) + "."
    if len(whys) > 1:
        last_comma = why_text.rfind(",")
        if last_comma != -1:
            why_text = why_text[:last_comma] + ", and" + why_text[last_comma+1:]
            
    # capitalize the sentence nicely
    why_text = why_text.capitalize()
    
    # Advice building
    if score >= 0.7:
        if has_url:
            advices.append("Do not click any links or download attachments.")
        if has_sensitive:
            advices.append("Never share passwords, PINs, or credentials.")
        advices.append("Delete and block the sender immediately.")
    elif score >= 0.3:
        if has_url:
            advices.append("Be careful; do not click link unless you are absolutely sure of the official sender.")
        if has_sensitive:
            advices.append("Do not share verification codes.")
        advices.append("Verify the details independently via an official channel if you think it is from a legitimate service.")
    else:
        advices.append("You can interact safely, but always practice security vigilance before clicking links.")
        
    advice_text = " ".join(advices)
    
    return {
        "why": why_text,
        "advice": advice_text,
        "source": "fallback"
    }
