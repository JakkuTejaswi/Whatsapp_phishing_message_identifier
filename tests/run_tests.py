import urllib.request
import json
import time

PHISHING_TESTS = [
    {
        "description": "Urgent IP Verification",
        "sender": "+1234567890",
        "message": "URGENT: Your account has been suspended due to unauthorized login attempts. Click here to verify now: http://192.168.1.100/login"
    },
    {
        "description": "Bait Lottery with Shortener",
        "sender": "+1987654321",
        "message": "Hi, you have won a free iPhone! Claim your reward immediately at http://bit.ly/free-reward-gift-928"
    },
    {
        "description": "Security OTP request (no URL)",
        "sender": "+1444555666",
        "message": "Action Required: We detected a security alert on your account. Please reply with your password and verification OTP to secure it."
    },
    {
        "description": "Bank expiry on suspicious TLD",
        "sender": "+1222333444",
        "message": "Dear customer, your bank account access will expire soon. Please click http://secure-banking-update.xyz to avoid fees."
    },
    {
        "description": "Credit Card/CVV update with shortener",
        "sender": "+1555666777",
        "message": "Final Notice: Your credit card payment failed. Immediately visit http://cutt.ly/cc-verify-911 and enter your CVV details to prevent locking."
    },
    {
        "description": "Unauthorized transaction + IP URL + PIN",
        "sender": "+1666777888",
        "message": "We detected an unauthorized transaction of $500 on your card. If this wasn't you, please confirm immediately by verifying your PIN at http://103.22.12.5/login"
    }
]

SAFE_TESTS = [
    {
        "description": "Standard meeting check",
        "sender": "+1122334455",
        "message": "Hey team, just checking if we are still meeting at 3 PM today. Let me know!"
    },
    {
        "description": "Family text",
        "sender": "+1999888777",
        "message": "Hi mom, I will be late for dinner. Please don't wait up for me."
    },
    {
        "description": "Legitimate shipping notification",
        "sender": "Amazon",
        "message": "Your package from Amazon has been shipped and will arrive tomorrow. Check progress on the official website: https://www.amazon.com/orders"
    },
    {
        "description": "Homework discussion",
        "sender": "+1777777777",
        "message": "Hey, did you finish the homework for the physics class? Let's discuss it tonight."
    },
    {
        "description": "Doctor appointment reminder",
        "sender": "Clinic",
        "message": "Reminder: Your appointment with Dr. Smith is scheduled for Monday at 10:00 AM."
    },
    {
        "description": "Newsletter welcome",
        "sender": "Newsletter",
        "message": "Thanks for subscribing to our weekly newsletter! You will receive articles every Thursday."
    }
]

def run_post(url: str, data: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(data).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    try:
        with urllib.request.urlopen(req) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        print(f"HTTP Error: {e.code} - {e.read().decode('utf-8')}")
        raise e

def print_test_results(title: str, results: list):
    print("=" * 100)
    print(f" {title} ")
    print("=" * 100)
    for idx, test in enumerate(results, 1):
        print(f"Test #{idx}: {test['description']}")
        print(f"Message: {test['message']}")
        print(f"Response Verdict: {test['response'].get('verdict')}")
        print(f"Risk Score: {test['response'].get('score')}")
        print("Reasons Triggered:")
        for reason in test['response'].get('reasons', []):
            print(f"  - {reason}")
        print("-" * 100)

def main():
    api_url = "http://127.0.0.1:8000/api/check"
    print(f"Starting test execution against: {api_url}")
    
    # Run phishing checks
    phishing_results = []
    for test in PHISHING_TESTS:
        res = run_post(api_url, {"message": test["message"], "sender": test["sender"]})
        test["response"] = res
        phishing_results.append(test)
        time.sleep(0.1)
        
    # Run safe checks
    safe_results = []
    for test in SAFE_TESTS:
        res = run_post(api_url, {"message": test["message"], "sender": test["sender"]})
        test["response"] = res
        safe_results.append(test)
        time.sleep(0.1)

    print_test_results("PHISHING PAYLOADS", phishing_results)
    print_test_results("SAFE PAYLOADS", safe_results)

if __name__ == "__main__":
    main()
