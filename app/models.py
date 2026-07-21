from pydantic import BaseModel, Field
from typing import List, Optional
from datetime import datetime

class CheckRequest(BaseModel):
    message: str = Field(..., min_length=1, description="The message content to analyze")
    sender: Optional[str] = Field(None, description="Sender identifier (e.g. phone number or username)")

class CheckResponse(BaseModel):
    verdict: str = Field(..., description="Verdict: 'phishing', 'suspicious', or 'safe'")
    score: float = Field(..., description="Overall risk / phishing score from 0.0 to 1.0")
    reasons: List[str] = Field(..., description="Reasons for the verdict based on rules triggered")
    method: str = Field("rules_only", description="Detection method used (rules, ml, hybrid)")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="Time of classification")
    why: Optional[str] = Field(None, description="Detailed explanation of why the message is classified this way")
    advice: Optional[str] = Field(None, description="Actionable advice for the user based on the classification")

class MessageLog(BaseModel):
    message: str
    sender: Optional[str]
    verdict: str
    score: float
    reasons: List[str]
    method: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    why: Optional[str] = None
    advice: Optional[str] = None
