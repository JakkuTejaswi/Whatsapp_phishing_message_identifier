import sys
import os
import argparse
from typing import List, Dict, Any

# Ensure UTF-8 output on Windows terminal
sys.stdout.reconfigure(encoding='utf-8')

# Ensure project root is in python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.rule_engine import check_rules
from app.ml_classifier import predict_ml

# 26 Diverse Test Cases
TEST_CASES = [
    # --- OBVIOUS PHISHING (ENGLISH) ---
    {
        "id": 1,
        "message": "URGENT: Your Axis Bank credit card KYC is expired. Visit https://axisbank-verify.xyz/update immediately to avoid account suspension!",
        "expected": "phishing",
        "description": "Obvious Bank KYC Phishing Link"
    },
    {
        "id": 2,
        "message": "You won Rs.25,00,000/- on KBC Lucky Draw! Contact lottery manager online via WhatsApp: wa.me/917894561230",
        "expected": "phishing",
        "description": "KBC Lottery bait with WA Shortener"
    },
    {
        "id": 3,
        "message": "Dear customer, your power will be disconnected at 10 PM. Please call electricity officer at 9876543210 immediately.",
        "expected": "phishing",
        "description": "Urgent electricity fraud (no link but call request)"
    },
    {
        "id": 4,
        "message": "Your Amazon package is on hold. Pay Rs 25 redelivery charge at http://cutt.ly/deliver-update now",
        "expected": "phishing",
        "description": "Package delivery scam with shortener"
    },
    {
        "id": 5,
        "message": "Earn Rs 5000 daily from home! Like YouTube videos. Contact HR on WhatsApp link: bit.ly/wfh-yt",
        "expected": "phishing",
        "description": "Part-time job/WFH bait with shortener"
    },
    {
        "id": 6,
        "message": "We detected an unauthorized transaction of $500 on your card. Verify your credit card number & CVV pin at http://192.168.1.1/login now.",
        "expected": "phishing",
        "description": "Credit card scam with IP address URL"
    },

    # --- OBVIOUS PHISHING (HINGLISH / HINDI-ENGLISH) ---
    {
        "id": 7,
        "message": "Apka SBI credit card block ho gaya hai. KYC complete karein is link par: http://sbi-verify.xyz/login",
        "expected": "phishing",
        "description": "SBI KYC block Hinglish with bad TLD"
    },
    {
        "id": 8,
        "message": "Dear customer, apka electricity bill pending hai. Aaj raat connection cut ho jayega. Urgent contact call karein helpline number par: 9283748293",
        "expected": "phishing",
        "description": "Electricity disconnect Hinglish call"
    },
    {
        "id": 9,
        "message": "Congratulations! Aapko Kio Jio ki taraf se 25 lakh ki lottery mili hai, lottery prize online claim karne ke liye contact karein: 9283748291",
        "expected": "phishing",
        "description": "Jio Lottery Hinglish call bait"
    },
    {
        "id": 10,
        "message": "Double your money in 7 days guaranteed scheme! Click here to join our WhatsApp group: bit.ly/double-money-india",
        "expected": "phishing",
        "description": "Double money scam with short link"
    },

    # --- OBVIOUS SAFE (ENGLISH) ---
    {
        "id": 11,
        "message": "Shall we meet for coffee near Connaught Place at 5 PM today? Let me know.",
        "expected": "safe",
        "description": "Casual meeting plan"
    },
    {
        "id": 12,
        "message": "Hey, did you pick up the milk and bread on your way back?",
        "expected": "safe",
        "description": "Family household item request"
    },
    {
        "id": 13,
        "message": "Reminder: Your annual dental checkup is scheduled for next Monday at 10:00 AM.",
        "expected": "safe",
        "description": "Appointment reminder"
    },
    {
        "id": 14,
        "message": "Your order from Flipkart has been dispatched! Track it on the official app: https://www.flipkart.com/orders",
        "expected": "safe",
        "description": "Flipkart order notification with secure official domain"
    },
    {
        "id": 15,
        "message": "Traffic is extremely heavy near Indiranagar, please take an alternate route.",
        "expected": "safe",
        "description": "Local traffic advisory"
    },
    {
        "id": 16,
        "message": "Happy Diwali from our family to yours! Have a wonderful and prosperous year ahead.",
        "expected": "safe",
        "description": "Festive holiday greeting"
    },

    # --- OBVIOUS SAFE (HINGLISH / HINDI-ENGLISH) ---
    {
        "id": 17,
        "message": "Mummy, main late ho jaunga aaj office se. Dinner ke liye mat rukna.",
        "expected": "safe",
        "description": "Hinglish family safety check"
    },
    {
        "id": 18,
        "message": "Kal subah 9 baje match hai, ready rehna time par cricket ground pe.",
        "expected": "safe",
        "description": "Hinglish sports plan"
    },
    {
        "id": 19,
        "message": "Aapka gas cylinder delivery schedule hai. Delivery boy ko 850/- cash payment karein.",
        "expected": "safe",
        "description": "Gas connection schedule notification"
    },
    {
        "id": 20,
        "message": "Bhai, kal subah call karna free hoke, urgent project details discussion karna hai.",
        "expected": "safe",
        "description": "Hinglish work contact ('urgent' but safe context)"
    },

    # --- TRICKY BORDERLINE / SUSPICIOUS ---
    {
        "id": 21,
        "message": "Please reset your password by replying to this message with your current OTP.",
        "expected": "suspicious",
        "description": "OTP Request over text (No URL, suspicious)"
    },
    {
        "id": 22,
        "message": "Urgent: The server is down. Can you share the login password for the database? Need to check logs.",
        "expected": "suspicious",
        "description": "Internal work credential request ('urgent', 'password' - suspicious)"
    },
    {
        "id": 23,
        "message": "Warning: Be aware of phishing messages asking for your bank PIN or OTP. Never share your details with anyone.",
        "expected": "safe",
        "description": "Phishing advisory warning (contains bad words, but safe intent)"
    },
    {
        "id": 24,
        "message": "Important security update: We have updated our privacy policy. Check it out at https://www.google.com/privacy/policy",
        "expected": "safe",
        "description": "Legitimate privacy update link"
    },
    {
        "id": 25,
        "message": "Congratulations on graduating! Here is a gift voucher from us: https://gift.com/claim-coupon",
        "expected": "suspicious",
        "description": "Gift voucher link (borderline, gift / congrats language)"
    },
    {
        "id": 26,
        "message": "Bhai, tera OTP kya aya? Mujhe login karna hai temporary check ke liye.",
        "expected": "suspicious",
        "description": "Hinglish requesting OTP ('OTP', 'login')"
    }
]

def evaluate(rule_w: float, ml_w: float, suspicious_thresh: float, phishing_thresh: float, verbose: bool = False):
    correct_count = 0
    mismatches = []
    
    if verbose:
        print("\n" + "="*90)
        print(f"EVALUATING: Rule Weight={rule_w:.2f}, ML Weight={ml_w:.2f}, Suspicious Thresh={suspicious_thresh:.2f}, Phishing Thresh={phishing_thresh:.2f}")
        print("="*90)
        print(f"{'ID':<3} | {'Expected':<10} | {'Pred':<10} | {'Score':<5} | {'RuleS':<5} | {'ML_S':<5} | {'Description'}")
        print("-" * 90)

    for case in TEST_CASES:
        msg = case["message"]
        expected = case["expected"]
        desc = case["description"]
        
        # Analyze with Rule Engine
        rule_res = check_rules(msg)
        rule_score = rule_res["score"]
        
        # Analyze with ML Classifier
        ml_score = predict_ml(msg)
        
        # Combine
        combined_score = round(rule_w * rule_score + ml_w * ml_score, 2)
        
        # Determine verdict
        if combined_score >= phishing_thresh:
            pred = "phishing"
        elif combined_score >= suspicious_thresh:
            pred = "suspicious"
        else:
            pred = "safe"
            
        is_correct = (pred == expected)
        if is_correct:
            correct_count += 1
        else:
            mismatches.append({
                "id": case["id"],
                "message": msg,
                "expected": expected,
                "pred": pred,
                "score": combined_score,
                "rule_score": rule_score,
                "ml_score": ml_score,
                "description": desc,
                "reasons": rule_res["reasons"]
            })
            
        if verbose:
            marker = "✔️" if is_correct else "❌"
            print(f"{case['id']:<3} | {expected:<10} | {pred:<10} | {combined_score:<5.2f} | {rule_score:<5.2f} | {ml_score:<5.2f} | {marker} {desc}")
            
    accuracy = correct_count / len(TEST_CASES)
    
    if verbose:
        print("-" * 90)
        print(f"Accuracy: {accuracy:.2%} ({correct_count}/{len(TEST_CASES)} correct)")
        if mismatches:
            print("\nMismatches detail:")
            for m in mismatches:
                print(f"ID {m['id']}: [{m['description']}]")
                print(f"  Message: '{m['message']}'")
                print(f"  Expected: {m['expected']}, Predicted: {m['pred']} (Score: {m['score']:.2f}, Rule: {m['rule_score']:.2f}, ML: {m['ml_score']:.2f})")
                print(f"  Rule Reasons: {m['reasons']}")
                print()
                
    return accuracy, mismatches

def grid_search():
    print("Running Grid Search to find optimal weights and thresholds...")
    best_acc = 0.0
    best_config = {}
    
    # We want rule_weight + ml_weight = 1.0
    # Let's explore weight proportions: rule_weight from 0.2 to 0.8
    # thresholds: suspicious from 0.2 to 0.45, phishing from 0.55 to 0.8
    
    for rule_w_percent in range(20, 81, 5):
        rule_w = rule_w_percent / 100.0
        ml_w = 1.0 - rule_w
        for s_thresh_pct in range(20, 46, 5):
            s_thresh = s_thresh_pct / 100.0
            for p_thresh_pct in range(55, 81, 5):
                p_thresh = p_thresh_pct / 100.0
                
                acc, mismatches = evaluate(rule_w, ml_w, s_thresh, p_thresh, verbose=False)
                # We also penalize mismatching phishing -> safe or safe -> phishing heavily
                penalty = 0
                for m in mismatches:
                    if m["expected"] == "safe" and m["pred"] == "phishing":
                        penalty += 2.0  # False Positive (annoying to user)
                    elif m["expected"] == "phishing" and m["pred"] == "safe":
                        penalty += 3.0  # False Negative (dangerous!)
                    elif m["expected"] == "safe" and m["pred"] == "suspicious":
                        penalty += 0.5
                    elif m["expected"] == "phishing" and m["pred"] == "suspicious":
                        penalty += 1.0
                    else:
                        penalty += 0.5
                        
                scoreVal = acc * 100.0 - penalty
                
                if scoreVal > best_acc:
                    best_acc = scoreVal
                    best_config = {
                        "rule_w": rule_w,
                        "ml_w": ml_w,
                        "suspicious_thresh": s_thresh,
                        "phishing_thresh": p_thresh,
                        "accuracy": acc,
                        "mismatches_count": len(mismatches)
                    }
                    
    print(f"\nBest Config Found:")
    print(f"  Rule Weight: {best_config['rule_w']:.2f}")
    print(f"  ML Weight: {best_config['ml_w']:.2f}")
    print(f"  Suspicious Threshold: {best_config['suspicious_thresh']:.2f}")
    print(f"  Phishing Threshold: {best_config['phishing_thresh']:.2f}")
    print(f"  Accuracy: {best_config['accuracy']:.2%}")
    print(f"  Number of Mismatches: {best_config['mismatches_count']}")
    
    # Run best config with verbose output
    evaluate(
        best_config['rule_w'], 
        best_config['ml_w'], 
        best_config['suspicious_thresh'], 
        best_config['phishing_thresh'], 
        verbose=True
    )

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--search", action="store_true", help="Run automated grid search for optimal parameters")
    parser.add_argument("--rule-w", type=float, default=0.5, help="Rule weight (default 0.5)")
    parser.add_argument("--ml-w", type=float, default=0.5, help="ML weight (default 0.5)")
    parser.add_argument("--suspicious-t", type=float, default=0.3, help="Suspicious threshold (default 0.3)")
    parser.add_argument("--phishing-t", type=float, default=0.7, help="Phishing threshold (default 0.7)")
    
    args = parser.parse_args()
    
    # Redirect all stdout to a file with proper UTF-8 encoding
    os.makedirs("tmp", exist_ok=True)
    report_file = open("tmp/utf8_grid_search_output.txt", "w", encoding="utf-8")
    sys.stdout = report_file
    
    try:
        if args.search:
            grid_search()
        else:
            evaluate(args.rule_w, args.ml_w, args.suspicious_t, args.phishing_t, verbose=True)
    finally:
        sys.stdout = sys.__stdout__
        report_file.close()
        print("Tuning evaluation completed and saved to tmp/utf8_grid_search_output.txt")

