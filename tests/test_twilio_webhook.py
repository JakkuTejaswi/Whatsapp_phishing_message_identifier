import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET
import sys

def test_webhook():
    sys.stdout.reconfigure(encoding='utf-8')
    url = "http://127.0.0.1:8000/webhook/twilio"
    payload = {
        "Body": "URGENT: Your SBI account has been locked. Please update your KYC immediately at http://secure-pay-sbi.xyz/login to verify your account.",
        "From": "whatsapp:+919876543210",
        "To": "whatsapp:+14155238886"
    }
    
    print(f"Sending mock Twilio POST request to {url}...")
    encoded_data = urllib.parse.urlencode(payload).encode("utf-8")
    
    req = urllib.request.Request(
        url,
        data=encoded_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST"
    )
    
    try:
        with urllib.request.urlopen(req) as response:
            status = response.status
            body = response.read().decode("utf-8")
            print(f"Response Status: {status}")
            print("\nResponse Body (XML):")
            print(body)
            
            # Parse XML response
            root = ET.fromstring(body)
            if root.tag != "Response":
                print("Error: Root tag is not <Response>")
                sys.exit(1)
            
            message_elem = root.find("Message")
            if message_elem is None:
                print("Error: No <Message> element found in TwiML response")
                sys.exit(1)
                
            reply_text = message_elem.text
            print("\nExtracted Reply Message on WhatsApp:")
            print("=" * 60)
            print(reply_text)
            print("=" * 60)
            
            if "PHISHING" in reply_text:
                print("\nSUCCESS: Phishing check was successfully routed and detected via Twilio webhook!")
            else:
                print("\nWARNING: Verdict was not classified as PHISHING. Check model performance.")
                sys.exit(1)
                
    except Exception as e:
        print(f"Test failed with error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    test_webhook()
