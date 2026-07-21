import urllib.request
import urllib.parse
import json
import xml.etree.ElementTree as ET
import sys
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("test_day4")

API_CHECK_URL = "http://127.0.0.1:8000/api/check"
WEBHOOK_URL = "http://127.0.0.1:8000/webhook/twilio"

def send_check_request(message: str, sender: str = "+919876543210") -> dict:
    payload = {"message": message, "sender": sender}
    req = urllib.request.Request(
        API_CHECK_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode("utf-8"))

def send_webhook_request(body: str, sender: str = "whatsapp:+919876543210") -> dict:
    payload = {
        "Body": body,
        "From": sender,
        "To": "whatsapp:+14155238886"
    }
    encoded_data = urllib.parse.urlencode(payload).encode("utf-8")
    req = urllib.request.Request(
        WEBHOOK_URL,
        data=encoded_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST"
    )
    with urllib.request.urlopen(req) as resp:
        xml_res = resp.read().decode("utf-8")
        # Parse XML
        root = ET.fromstring(xml_res)
        message_elem = root.find("Message")
        reply = message_elem.text if message_elem is not None else ""
        return {"raw": xml_res, "reply": reply}

def main():
    sys.stdout.reconfigure(encoding='utf-8')
    print("=" * 80)
    print("RUNNING DAY 4 INTEGRATION TESTS")
    print("=" * 80)
    
    # 1. Test Phishing Message to API
    print("\n1. Testing phishing message via /api/check...")
    phish_msg = "URGENT: Please verify your bank code at http://cutt.ly/bank-verify now to avoid account suspension!"
    res = send_check_request(phish_msg)
    print(f"Verdict: {res.get('verdict')}")
    print(f"Score: {res.get('score')}")
    print(f"Why: {res.get('why')}")
    print(f"Advice: {res.get('advice')}")
    assert res.get("verdict") == "phishing", "Should be phishing"
    assert "why" in res and "advice" in res, "Should contain why and advice"
    print("✔️ Phishing check passed.")

    # 2. Test borderline cases (0.35-0.65) where LLM reasoner is theoretically triggered
    print("\n2. Testing borderline message via /api/check...")
    # This has low-risk elements, triggering only some indicators to land in the 0.35-0.65 band
    borderline_msg = "Please verify your account access details at http://example.xyz"
    res = send_check_request(borderline_msg)
    print(f"Verdict: {res.get('verdict')}")
    print(f"Score: {res.get('score')}")
    print(f"Why: {res.get('why')}")
    print(f"Advice: {res.get('advice')}")
    assert "why" in res and "advice" in res, "Should contain why and advice"
    print("✔️ Borderline check passed (OpenAI fallback handled gracefully).")

    # 3. Test safe message
    print("\n3. Testing safe message via /api/check...")
    safe_msg = "Hey, let's meet up today evening for coffee at Starbucks."
    res = send_check_request(safe_msg)
    print(f"Verdict: {res.get('verdict')}")
    print(f"Score: {res.get('score')}")
    print(f"Why: {res.get('why')}")
    print(f"Advice: {res.get('advice')}")
    assert res.get("verdict") == "safe", "Should be safe"
    print("✔️ Safe check passed.")

    # 4. Test WhatsApp reply format via Twilio Webhook
    print("\n4. Testing visual WhatsApp reply format on Twilio webhook...")
    webhook_res = send_webhook_request("ALERT: Your banking pin has expired. Reset immediately at http://some-fake-url.xyz")
    reply = webhook_res["reply"]
    print("Twilio Webhook Response Reply:")
    print("-" * 60)
    print(reply)
    print("-" * 60)
    assert "*Why:*" in reply, "Should contain *Why:* section"
    assert "*Advice:*" in reply, "Should contain *Advice:* section"
    assert "Likely PHISHING" in reply or "SUSPICIOUS" in reply, "Should match phishing/suspicious pattern"
    assert "wrong" in reply, "Should contain feedback guidance"
    print("✔️ Visual WhatsApp reply format check passed.")

    # 5. Test Feedback Loop (replying "wrong")
    print("\n5. Testing user feedback mechanism ('wrong' reply)...")
    feedback_res = send_webhook_request("wrong")
    feedback_reply = feedback_res["reply"]
    print("Twilio Feedback Reply:")
    print("-" * 60)
    print(feedback_reply)
    print("-" * 60)
    assert "feedback" in feedback_reply.lower() or "correction" in feedback_reply.lower(), "Should output feedback message"
    print("✔️ Feedback loop check passed.")
    
    print("\nALL DAY 4 TESTS PASSED SUCCESSFULLY! 🎉")
    print("=" * 80)

if __name__ == "__main__":
    main()
