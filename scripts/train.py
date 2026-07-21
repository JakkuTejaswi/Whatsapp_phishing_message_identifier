import os
import re
import random
import urllib.request
import zipfile
import joblib
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, accuracy_score

# -------------------------------------------------------------
# 1. Dataset Generation (Indian WhatsApp Scams & Safe Forwards)
# -------------------------------------------------------------

def generate_indian_data():
    random.seed(42)
    phishing_messages = []
    safe_messages = []

    # --- PHISHING SCHEMES ---
    
    # 1. Electricity Disconnection (30 samples)
    electricity_companies = [
        "MSEDCL", "BESCOM", "PSPCL", "BSES Yamuna", "BSES Rajdhani", 
        "TNEB", "UPPCL", "WBSEDCL", "Adani Electricity", "Tata Power", 
        "APSPDCL", "TSSPDCL", "DHBVN", "KSEB", "MPPKVVCL"
    ]
    electricity_templates = [
        "URGENT: Dear customer, your electricity power connection of consumer number {consumer} will be disconnected tonight at {time} from office because your previous month bill was not updated. Please immediately contact our helpline officer {officer} at {phone}.",
        "Dear customer your electricity power will be disconnected at {time} tonight from electricity office. Immediately call our power officer {officer} at {phone} for bill status update. Thank you.",
        "Alert: Please pay your pending electricity bill of Rs {amount} immediately to avoid disconnection of consumer ID {consumer}. Contact helper {officer} at {phone} now.",
        "Dear Consumer, your electricity power will successfully disconnected tonight at {time} PM. To avoid this please contact our Head Office Assistant {officer} WhatsApp/Call {phone} immediately.",
        "Dear customer, your electricity bill is outstanding. Your power connection will block tonight. Please make payment or contact office {officer}: {phone}."
    ]
    for _ in range(30):
        consumer = "".join(random.choices("0123456789", k=10))
        time = random.choice(["8:30 PM", "9:30 PM", "10:00 PM", "9:00 PM", "11:30 PM"])
        officer = random.choice([
            "Amit Kumar", "Rajesh Sharma", "Sanjay Patil", "Suresh Mehta", "A.K. Sen", 
            "M.K. Roy", "Vikram Singh", "Verma Ji", "Tiwari Ji", "Dinesh Gupta"
        ])
        phone = random.choice(["+91", ""]) + str(random.randint(6000000000, 9999999999))
        amount = str(random.randint(450, 8750))
        template = random.choice(electricity_templates)
        company = random.choice(electricity_companies)
        msg = template.format(consumer=consumer, time=time, officer=officer, phone=phone, amount=amount)
        # Randomly prepend company name
        if random.random() > 0.3:
            msg = f"[{company}] {msg}"
        phishing_messages.append(msg)

    # 2. KBC Lottery / SIM lucky Draw (30 samples)
    kbc_managers = [
        "Mr. Rana Pratap Singh", "Mr. Vijay Kumar", "Mr. Akash Verma", 
        "Mr. Vinay Sharma", "Mr. Sunil Dutt", "Mr. Sandeep Patra", 
        "Mr. Rajesh Kumar", "Mr. Manoj Joshi", "Mr. Harish Rawat"
    ]
    kbc_templates = [
        "CONGRATULATIONS!! Your WhatsApp mobile number has won Rs. 25,00,000/- (25 Lakhs) in KBC Kaun Banega Crorepati WhatsApp Lucky Draw 2026. Your Lottery No is {lottery_no}. Contact KBC lottery manager {manager} on WhatsApp {phone} to claim your prize.",
        "KBC Lucky Draw Office Mumbai: You won cash prize of Rs 50 Lakhs in KBC All India SIM Card Lucky Draw. To get your lottery file, WhatsApp KBC Manager {manager} at {phone} immediately.",
        "Dear Friend call or WhatsApp KBC lottery manager {manager} at {phone} now to receive your KBC lottery prize of Rs 25 Lakhs. Lottery number is {lottery_no}.",
        "Winner Alert! Your Sim card won Rs. 35,00,000/- on Kaun Banega Crorepati program. This is official luckydraw. Contact KBC manager {manager} on customer care {phone} to initiate bank transfer.",
        "Greetings, your mobile number has been selected in KBC & Jio Lucky Draw of Rs. 25 Lakhs. Contact Mr. {manager} WhatsApp phone: {phone}. Lottery code {lottery_no}."
    ]
    for _ in range(30):
        lottery_no = f"KBC-{random.randint(1000, 9999)}"
        manager = random.choice(kbc_managers)
        phone = random.choice(["+91", ""]) + str(random.randint(6000000000, 9999999999))
        template = random.choice(kbc_templates)
        msg = template.format(lottery_no=lottery_no, manager=manager, phone=phone)
        phishing_messages.append(msg)

    # 3. Bank block / KYC update / PAN card block (30 samples)
    banks = ["SBI", "HDFC", "ICICI", "PNB", "Bank of Baroda", "Axis Bank", "Kotak Bank", "Union Bank"]
    bank_templates = [
        "Dear customer, your online {bank} credit card / net banking account has been suspended for KYC update. Please click {link} immediately to avoid permanent block.",
        "{bank} Alert: Dear customer, your netbanking will block today. Please update your pan card linked to your account by visiting the link: {link} now.",
        "Dear {bank} user, we detected suspicious login attempts on your account. Please secure it immediately by verifying your details at {link}.",
        "Attention: Your {bank} account status is set to EXPIRED. Click {link} to complete re-KYC online and reactivate your mobile banking application within 24 hours.",
        "SBI Customer: Your SBI Netbanking account is blocked. Please link PIN & PAN card immediately. Visit: {link} to resume login service today."
    ]
    for _ in range(30):
        bank = random.choice(banks)
        link = random.choice([
            "bit.ly/sbi-kyc-verify", "cutt.ly/hdfc-net-update", "tinyurl.com/icici-bank-kyc", 
            "secure-pay-sbi.xyz", "verify-netbanking-axis.top", "sbi-pan-link.info",
            "pnb-kyc-update.xyz", "myonline-sbi-portal.club", "axisbank-service-login.work"
        ])
        template = random.choice(bank_templates)
        msg = template.format(bank=bank, link=link)
        phishing_messages.append(msg)

    # 4. Part-time Job Scams (30 samples)
    job_companies = ["Amazon India", "Shopee", "Flipkart", "YouTube Media Ltd", "Telegram Group", "Google Maps Reviewers", "Netflix India", "Airtel Recruiters"]
    job_templates = [
        "Earn daily Rs. {low} to Rs. {high} by working 10-20 minutes daily from home! Job is simple: rate hotels and review local spots. No age limit. Contact HR on WhatsApp: {link}",
        "URGENT WORK FROM HOME: Part-time job for students & housewives. Earn up to Rs {high} per day by liking YouTube videos. Contact coordinator at {link} to start today.",
        "Greeting! I am HR from {company}. We got your resume. We offer part-time jobs paying hourly Rs {low}. Message us on {link} to get your first reward of Rs 200.",
        "Congratulations! Your resume has been shortlisted for part-time job. Daily income: Rs.{low}-Rs.{high}. Daily dispatch. Click {link} to claim your slot now.",
        "Hello! I am a recruiter. Earn Rs. {low} per day just by reviewing products on Amazon. No deposit required. Contact us on WhatsApp: {link}."
    ]
    for _ in range(30):
        company = random.choice(job_companies)
        low = random.choice([1000, 1500, 2000, 3000])
        high = random.choice([5000, 8000, 10000, 12000])
        link = random.choice([
            "wa.me/91" + str(random.randint(6000000000, 9999999999)),
            "cutt.ly/remote-jobs-india", "bit.ly/part-time-hr-job",
            "t.me/earn-daily-bonus-india"
        ])
        template = random.choice(job_templates)
        msg = template.format(company=company, low=low, high=high, link=link)
        phishing_messages.append(msg)

    # 5. Fake Delivery / India Post / Redirection (30 samples)
    couriers = ["India Post", "Speed Post", "DHL Express", "Delhivery", "BlueDart", "DTDC Courier"]
    delivery_templates = [
        "Your package from {courier} arrived at the sorting center but failed to deliver because of incorrect home address. Update details and pay Rs {fee} redirection charges at: {link}",
        "ALERT: Speed Post package tracking {track} is suspended. Please verify your address within 24 hours at the link {link} or package will be returned to sender.",
        "India Post: Your parcel is on hold due to missing street name. Go to {link} and correct address to process the delivery today.",
        "Dear Customer, DTDC courier could not ship payload {track} because of custom duty pending. Pay Rs {fee} via online link to release: {link}",
        "Your parcel from Delhivery has reached Mumbai Hub. Please confirm your delivery location within today or delivery is canceled: {link}"
    ]
    for _ in range(30):
        courier = random.choice(couriers)
        fee = random.choice([15, 25, 49, 99])
        track = "IN" + "".join(random.choices("0123456789", k=9)) + "IN"
        link = random.choice([
            "indiapost-address-redirection.xyz", "speedpost-delivery-update.club", 
            "dhl-tracking-india.info", "bit.ly/track-package-india", 
            "cutt.ly/india-post-update", "post-tracking-office.top"
        ])
        template = random.choice(delivery_templates)
        msg = template.format(courier=courier, fee=fee, track=track, link=link)
        phishing_messages.append(msg)

    # --- SAFE/NORMAL MESSAGE FORWARDS ---
    
    # 1. Festival Wishes (40 samples)
    festivals = [
        "Diwali", "Holi", "Eid", "Christmas", "New Year", "Raksha Bandhan", 
        "Navratri", "Independence Day", "Durga Puja", "Ganesh Chaturthi", 
        "Janmashtami", "Makar Sankranti", "Pongal"
    ]
    wish_templates = [
        "Wishing you and your family a very happy and prosperous {festival}! May this festival bring joy, peace, and good health to everyone.",
        "May the divine blessings of {festival} fill your home with happiness, love, and light. Have a wonderful day ahead with your family!",
        "Happy {festival} to you and your loved ones! Stay safe, enjoy the sweet treats and celebrations. Sending warmth!",
        "Warm greetings on {festival}! Hoping this auspicious day lights up your life with prosperity and abundant success. Stay blessed.",
        "Subh {festival}! May the warmth & splendor of this beautiful day fill your life with success and happiness."
    ]
    for _ in range(40):
        festival = random.choice(festivals)
        template = random.choice(wish_templates)
        safe_messages.append(template.format(festival=festival))

    # 2. Jokes & Greetings & Quotes (45 samples)
    good_wishes = [
        "Good morning! May your day be as bright as the morning sun. Have a productive and wonderful day ahead!",
        "Good night, sleep tight! Tomorrow is a new day full of opportunities. Sweet dreams.",
        "A clean house is a sign of a wasted life. So let's sit back, relax, and ignore the mess! 😂 Happy Weekend!",
        "Why don't scientists trust atoms? Because they make up everything! Hahaha, have a funny Friday!",
        "Life is short. Smile while you still have teeth! Good afternoon everyone.",
        "A successful life is not about wealth, it is about being happy with what you have. Good morning! 🌸",
        "Two monkeys are sharing a banana. One monkey says to the other, 'You are peeling it all wrong.' The other says, 'There is no wrong way to eat banana!' 😂",
        "Behind every great man is a woman rolling her eyes. Happy Sunday!",
        "Keep your face always toward the sunshine, and shadows will fall behind you. Good morning, have a great day!",
        "Forget the past; look forward to the future, for the best things are yet to come. Happy Monday!"
    ]
    # Expand slightly to get 45 samples
    days = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
    names = ["Amit", "Rohan", "Sneha", "Karan", "Pooja", "Arjun", "Neha"]
    for i in range(45):
        base_greet = good_wishes[i % len(good_wishes)]
        # Add some variations
        day = random.choice(days)
        name = random.choice(names)
        if "morning" in base_greet.lower():
            msg = f"Good morning {name}! Hope you have a wonderful {day}."
        elif "night" in base_greet.lower():
            msg = f"Good night {name}. See you tomorrow."
        else:
            msg = base_greet + f" Have a happy {day}."
        safe_messages.append(msg)

    # 3. News & Local advisories (35 samples)
    news_templates = [
        "Traffic advisory: Avoid the road near {place} due to waterlogging and slow-moving traffic. Please take alternative routes.",
        "Weather Alert: IMD predicts heavy rainfall in {city} for the next 48 hours. Stay indoors and stay safe.",
        "Notice from the Resident Welfare Association: Water supply will be disrupted tomorrow from {time_start} to {time_end} due to maintenance work in the main tank.",
        "Metro update: Services on the {line} line are running normally after a brief delay. Commuters can travel without issues.",
        "Public announcement: Local civic body is organising a free medical camp this Saturday at {place} from 10 AM to 5 PM. Open for all."
    ]
    places = ["Connaught Place", "Indiranagar", "Salt Lake Sector V", "T Nagar", "Marathahalli", "Bandra Link Road", "Gachibowli"]
    cities = ["Delhi", "Bangalore", "Kolkata", "Chennai", "Mumbai", "Hyderabad", "Pune"]
    lines = ["Blue", "Yellow", "Red", "Green", "Purple"]
    for _ in range(35):
        place = random.choice(places)
        city = random.choice(cities)
        line = random.choice(lines)
        time_start = random.choice(["9:00 AM", "10:00 AM", "8:00 AM"])
        time_end = random.choice(["1:00 PM", "2:00 PM", "12:00 PM"])
        template = random.choice(news_templates)
        msg = template.format(place=place, city=city, line=line, time_start=time_start, time_end=time_end)
        safe_messages.append(msg)

    # 4. Personal/Casual Chat Forwards (30 samples)
    casual_templates = [
        "Hey, did you get the class notes for {subject}? Please share if you have them.",
        "Will you be joining the call at {time}? Let me know so we can coordinate properly.",
        "Please bring {item} when you come home from office tonight. Don't forget.",
        "Are we still on for {event} tomorrow? Just wanted to confirm.",
        "Please call me once you are free from the meeting, have something to discuss.",
        "Can we plan to meet up this Sunday for lunch? It's been a long time.",
        "Hi, I reached the venue. Where are you? Let me know."
    ]
    subjects = ["Physics", "Mathematics", "Machine Learning", "Database Systems", "Computer Networks"]
    items = ["milk and bread", "some fresh vegetables", "the dry cleaning", "the documents package", "dinner"]
    events = ["lunch", "movie", "cricket match", "football session", "coffee catchup"]
    for _ in range(30):
        subject = random.choice(subjects)
        item = random.choice(items)
        event = random.choice(events)
        time = random.choice(["4 PM", "6 PM", "12:30 PM", "7 PM"])
        template = random.choice(casual_templates)
        msg = template.format(subject=subject, item=item, event=event, time=time)
        safe_messages.append(msg)

    print(f"Generated {len(phishing_messages)} Indian WhatsApp Phishing messages.")
    print(f"Generated {len(safe_messages)} Indian WhatsApp Safe messages.")
    return phishing_messages, safe_messages

# -------------------------------------------------------------
# 2. Download and Parse UCI SMS Spam dataset
# -------------------------------------------------------------

def download_and_load_uci():
    url = "https://archive.ics.uci.edu/ml/machine-learning-databases/00228/smsspamcollection.zip"
    zip_path = "smsspamcollection.zip"
    data_dir = "data"
    os.makedirs(data_dir, exist_ok=True)
    target_path = os.path.join(data_dir, "SMSSpamCollection")

    if not os.path.exists(target_path):
        print(f"Downloading UCI SMS Spam Collection from {url}...")
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req) as response:
                with open(zip_path, 'wb') as out_file:
                    out_file.write(response.read())
            
            print("Extracting ZIP file...")
            with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                zip_ref.extractall(data_dir)
            
            # Clean up zip
            os.remove(zip_path)
            print("Dataset downloaded and extracted successfully!")
        except Exception as e:
            print(f"Error downloading dataset: {e}")
            raise e
    else:
        print("UCI SMS Spam Collection already exists in data/ directory.")

    texts, labels = [], []
    with open(target_path, 'r', encoding='utf-8') as f:
        for line in f:
            parts = line.strip().split('\t')
            if len(parts) == 2:
                label_str, text = parts
                label = 1 if label_str == "spam" else 0
                texts.append(text)
                labels.append(label)
    
    print(f"Loaded {len(texts)} samples from UCI dataset ({sum(labels)} spam, {len(labels) - sum(labels)} ham).")
    return texts, labels

# -------------------------------------------------------------
# 3. Main Model Training pipeline
# -------------------------------------------------------------

def main():
    # 1. Download/Load UCI dataset
    try:
        uci_texts, uci_labels = download_and_load_uci()
    except Exception as e:
        print(f"Could not load UCI SMS Spam dataset. Proceeding with custom generated data. Error: {e}")
        uci_texts, uci_labels = [], []

    # 2. Generate customized Indian WhatsApp forwards data
    ind_phish, ind_safe = generate_indian_data()
    
    # Label Indian WhatsApp data
    ind_texts = ind_phish + ind_safe
    ind_labels = [1] * len(ind_phish) + [0] * len(ind_safe)

    # 3. Combine both datasets
    all_texts = uci_texts + ind_texts
    all_labels = uci_labels + ind_labels
    
    print(f"Combined Dataset Size: {len(all_texts)} total samples.")
    print(f"Phishing/Spam count: {sum(all_labels)}")
    print(f"Safe/Ham count: {len(all_labels) - sum(all_labels)}")

    # 4. TF-IDF + Logistic Regression Train/Test Split
    X_train, X_test, y_train, y_test = train_test_split(
        all_texts, all_labels, test_size=0.2, random_state=42, stratify=all_labels
    )

    print("Training TF-IDF Vectorizer...")
    # Use unigrams and bigrams, limit features to keep the file size reasonable
    # WhatsApp texts use diverse slang, keeping stop_words=None or 'english'
    # By setting stop_words='english', we ignore very common english words but retain domain key terms.
    # Let's use stop_words='english' for overall standard SMS filtering.
    vectorizer = TfidfVectorizer(max_features=5000, ngram_range=(1, 2), stop_words='english')
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    print("Training Logistic Regression Model...")
    # class_weight='balanced' is important due to the class imbalance (many more safe than spam messages)
    model = LogisticRegression(class_weight='balanced', random_state=42, max_iter=1000)
    model.fit(X_train_vec, y_train)

    # 5. Evaluate model
    y_pred = model.predict(X_test_vec)
    accuracy = accuracy_score(y_test, y_pred)
    print("-------------------------------------------------------------")
    print(f"Model Test Evaluation Accuracy: {accuracy:.4f}")
    print("Classification Report:")
    print(classification_report(y_test, y_pred, target_names=["Safe", "Phishing"]))
    print("-------------------------------------------------------------")

    # 6. Save model and vectorizer to app/ml/ subdirectory
    os.makedirs(os.path.join("app", "ml"), exist_ok=True)
    vec_path = os.path.join("app", "ml", "tfidf_vectorizer.pkl")
    model_path = os.path.join("app", "ml", "lr_model.pkl")

    joblib.dump(vectorizer, vec_path)
    joblib.dump(model, model_path)
    print(f"Saved TF-IDF Vectorizer to: {vec_path}")
    print(f"Saved Logistic Regression model to: {model_path}")

    # 7. Quick verification on some specific Indian WhatsApp scam tests
    test_validation_messages = [
        "Dear customer, your electricity power will disconnected tonight at 9.30 pm from electricity office due to pending bills. Help: +918877226611",
        "Hi mom, I will be late for lunch today. Don't worry.",
        "CONGRATULATIONS!! Your mobile no has won 25 Lakhs in KBC Lucky Draw 2026. File 9382 click wa.me/917894561230",
        "Happy Diwali to you! May God bless you with prosperity.",
        "Dear customer, your SBI Netbanking account is blocked. Verify KYC now at http://secure-pay-sbi.xyz/login"
    ]
    print("\nVerification Test Cases:")
    for text in test_validation_messages:
        vec_text = vectorizer.transform([text])
        prob = model.predict_proba(vec_text)[0][1]
        verdict = "PHISHING" if prob >= 0.5 else "SAFE"
        print(f"Text: '{text}'")
        print(f"  -> Predicted Probability: {prob:.4f} ({verdict})")

if __name__ == "__main__":
    main()
