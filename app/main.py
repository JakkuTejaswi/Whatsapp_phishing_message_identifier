import logging
from contextlib import asynccontextmanager
from typing import Optional
from fastapi import FastAPI, HTTPException, status, Form, Response
from fastapi.middleware.cors import CORSMiddleware
from app.models import CheckRequest, CheckResponse
from app.rule_engine import check_rules
from app.ml_classifier import predict_ml
from app.database import Database, get_database
from twilio.twiml.messaging_response import MessagingResponse
from datetime import datetime
from app.llm_reasoner import explain_with_llm, generate_heuristic_explanation

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("phishing_bot.main")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Connect to MongoDB
    await Database.connect_db()
    yield
    # Shutdown: Disconnect from MongoDB
    await Database.disconnect_db()

app = FastAPI(
    title="Phishing Detection Bot API",
    description="API for checking phishing indicators in message texts using rule-based analysis.",
    version="1.0.0",
    lifespan=lifespan
)

# Enable CORS for local testing/web integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
async def root():
    return {
        "status": "healthy",
        "service": "Phishing Detection Bot API",
        "version": "1.0.0"
    }

@app.post("/api/check", response_model=CheckResponse)
async def check_message(request: CheckRequest):
    try:
        logger.info(f"Received verification request from sender: {request.sender}")
        
        # Check edge cases: empty messages or extremely long messages
        if not request.message or len(request.message.strip()) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Message is empty. Please verify messages with content."
            )
        if len(request.message) > 2000:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Message is too long. Please verify messages under 2000 characters."
            )
            
        # Analyze with rule engine
        rule_analysis = check_rules(request.message)
        rule_score = rule_analysis["score"]
        
        # Analyze with ML classifier
        ml_score = predict_ml(request.message)
        
        # Combine rule score and ML score (50/50 weight)
        combined_score = round(0.5 * rule_score + 0.5 * ml_score, 2)
        
        # Override for trusted domains when no other suspicious metrics are high
        if rule_analysis.get("all_urls_trusted", False) and rule_score <= 0.15:
            combined_score = min(combined_score, 0.25)
            
        # Determine combined verdict based on combined score
        if combined_score >= 0.60:
            verdict = "phishing"
        elif combined_score >= 0.45:
            verdict = "suspicious"
        else:
            verdict = "safe"
            
        # Create combined reasons list
        reasons = list(rule_analysis["reasons"])
        if len(reasons) == 1 and reasons[0] == "No suspicious indicators found.":
            if verdict != "safe":
                reasons = []
                
        # Append ML evaluation details
        reasons.append(f"ML Phishing Probability: {ml_score:.2f} (Rule-based Score: {rule_score:.2f})")
        
        # 6. Retrieve explanation (LLM or heuristic fallback)
        if 0.35 <= combined_score <= 0.65:
            explanation = await explain_with_llm(request.message, combined_score, rule_analysis["reasons"])
        else:
            explanation = generate_heuristic_explanation(request.message, combined_score, rule_analysis["reasons"])
            
        # Formulate response
        response = CheckResponse(
            verdict=verdict,
            score=combined_score,
            reasons=reasons,
            method="hybrid",
            why=explanation["why"],
            advice=explanation["advice"]
        )
        
        # Log check event to DB if available
        db = get_database()
        if db is not None:
            try:
                # Store message, sender, outcome, and timestamp
                log_entry = response.model_dump()
                log_entry["message"] = request.message
                log_entry["sender"] = request.sender
                
                # Insert asynchronously
                await db.checks.insert_one(log_entry)
                logger.info("Check logged successfully in MongoDB cluster.")
            except Exception as db_err:
                logger.warning(f"Failed to save check log to database: {db_err}")
                
        return response
        
    except Exception as e:
        logger.error(f"Error checking message: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Internal engine error: {str(e)}"
        )


@app.post("/webhook/twilio")
async def twilio_webhook(
    Body: Optional[str] = Form(None),
    From: str = Form(...),
    To: str = Form(...),
    NumMedia: int = Form(0)
):
    try:
        sender_phone = From.replace("whatsapp:", "") if From.startswith("whatsapp:") else From
        
        # Handle edge cases: empty messages, extremely long, non-text media (images/PDFs) Call/WhatsApp 
        if NumMedia > 0 or not Body or len(Body.strip()) == 0 or len(Body) > 2000:
            logger.info(f"Edge case hit in webhook: NumMedia={NumMedia}, len(Body)={len(Body) if Body else 0}")
            resp = MessagingResponse()
            resp.message("please forward text only")
            return Response(content=str(resp), media_type="application/xml")
            
        body_stripped = Body.strip()
        
        db = get_database()
        
        # Check if the user is submitting feedback
        if body_stripped.lower() == "wrong":
            logger.info(f"Feedback request received from sender {sender_phone}.")
            reply_message = "❌ Sorry, we couldn't find a record of your recent check to mark as incorrect."
            
            if db is not None:
                try:
                    # Find the latest check for this sender, sorted by timestamp descending
                    last_check = await db.checks.find_one(
                        {"sender": sender_phone},
                        sort=[("timestamp", -1)]
                    )
                    if last_check:
                        feedback_entry = {
                            "check_id": last_check["_id"],
                            "sender": sender_phone,
                            "message": last_check["message"],
                            "original_verdict": last_check["verdict"],
                            "original_score": last_check["score"],
                            "reported_at": datetime.utcnow(),
                            "feedback": "wrong"
                        }
                        await db.feedback_collection.insert_one(feedback_entry)
                        logger.info(f"Correction feedback saved for check {last_check['_id']}.")
                        reply_message = "Thank you for your feedback! We've recorded this correction in our database to retrain our AI models and improve future accuracy. 🛠️"
                except Exception as db_err:
                    logger.error(f"Error saving feedback to database: {db_err}")
                    reply_message = "Thank you for your feedback! We encountered a temporary database error, but we've logged your request. 🛠️"
            else:
                reply_message = "Thank you for your feedback! The database is currently unavailable, but your response has been logged. 🛠️"
            
            resp = MessagingResponse()
            resp.message(reply_message)
            return Response(content=str(resp), media_type="application/xml")

        logger.info(f"Received Twilio WhatsApp webhook from {From}. Content: '{Body[:50]}...'")
        
        # 1. Analyze with Rule Engine
        rule_analysis = check_rules(Body)
        rule_score = rule_analysis["score"]
        
        # 2. Analyze with ML Classifier
        ml_score = predict_ml(Body)
        
        # 3. Combined Score (50/50)
        combined_score = round(0.5 * rule_score + 0.5 * ml_score, 2)
        
        # Override for trusted domains when no other suspicious metrics are high
        if rule_analysis.get("all_urls_trusted", False) and rule_score <= 0.15:
            combined_score = min(combined_score, 0.25)
            
        # 4. Determine Verdict
        confidence_pct = int(combined_score * 100)
        if combined_score >= 0.60:
            verdict = "phishing"
            verdict_label = "Likely PHISHING"
            emoji = "🚨"
        elif combined_score >= 0.45:
            verdict = "suspicious"
            verdict_label = "SUSPICIOUS"
            emoji = "⚠️"
        else:
            verdict = "safe"
            verdict_label = "SAFE"
            emoji = "🟢"
            
        # 5. Build combined reasons list
        reasons = list(rule_analysis["reasons"])
        if len(reasons) == 1 and reasons[0] == "No suspicious indicators found.":
            if verdict != "safe":
                reasons = []
                
        # 6. Retrieve explanation (LLM or heuristic fallback)
        if 0.35 <= combined_score <= 0.65:
            explanation = await explain_with_llm(Body, combined_score, rule_analysis["reasons"])
        else:
            explanation = generate_heuristic_explanation(Body, combined_score, rule_analysis["reasons"])
            
        # 7. Compose WhatsApp reply message format
        reply_message = f"{emoji} *{verdict_label} ({confidence_pct}% confidence)*\n\n"
        reply_message += f"*Why:* {explanation['why']}\n\n"
        reply_message += f"*Advice:* {explanation['advice']}"
        
        # Add feedback hint to guide users on replying "wrong"
        if verdict != "safe":
            reply_message += "\n\n_(If you think this verdict is incorrect, reply with *\"wrong\"* to let us know.)_"
            
        # 8. Log check event to DB if available
        response_model = CheckResponse(
            verdict=verdict,
            score=combined_score,
            reasons=reasons + [f"ML Phishing Probability: {ml_score:.2f} (Rule-based Score: {rule_score:.2f})"],
            method="hybrid",
            why=explanation["why"],
            advice=explanation["advice"]
        )
        
        if db is not None:
            try:
                log_entry = response_model.model_dump()
                log_entry["message"] = Body
                log_entry["sender"] = sender_phone
                await db.checks.insert_one(log_entry)
                logger.info("Twilio check successfully logged to MongoDB.")
            except Exception as db_err:
                logger.warning(f"Failed to save Twilio check log to database: {db_err}")
                
        # 9. Create Twilio TwiML Response
        resp = MessagingResponse()
        resp.message(reply_message)
        
        return Response(content=str(resp), media_type="application/xml")
        
    except Exception as e:
        logger.error(f"Error handling Twilio webhook: {e}", exc_info=True)
        # Reply with a friendly error in WhatsApp
        resp = MessagingResponse()
        resp.message("❌ Sorry, there was an internal error analyzing the message.")
        return Response(content=str(resp), media_type="application/xml")

