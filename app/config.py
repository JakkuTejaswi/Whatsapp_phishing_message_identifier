from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    MONGODB_URI: str = "mongodb://localhost:27017"
    DB_NAME: str = "phishing_bot_db"
    TWILIO_ACCOUNT_SID: str = "mock_sid"
    TWILIO_AUTH_TOKEN: str = "mock_token"
    TWILIO_WHATSAPP_NUMBER: str = "whatsapp:+14155238886"
    OPENAI_API_KEY: str = "mock_key"
    PORT: int = 8000
    HOST: str = "127.0.0.1"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

settings = Settings()
