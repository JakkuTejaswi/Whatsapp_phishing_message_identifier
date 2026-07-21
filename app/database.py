import logging
from motor.motor_asyncio import AsyncIOMotorClient
from app.config import settings

logger = logging.getLogger("phishing_bot.database")

class Database:
    client: AsyncIOMotorClient = None
    db = None

    @classmethod
    async def connect_db(cls):
        try:
            logger.info(f"Connecting to MongoDB at {settings.MONGODB_URI.split('@')[-1] if '@' in settings.MONGODB_URI else settings.MONGODB_URI}...")
            cls.client = AsyncIOMotorClient(settings.MONGODB_URI, serverSelectionTimeoutMS=3000)
            cls.db = cls.client[settings.DB_NAME]
            # Simple ping to verify connection
            await cls.db.command("ping")
            logger.info("Successfully connected to MongoDB.")
        except Exception as e:
            logger.error(f"Could not connect to MongoDB database: {e}")
            logger.warning("Running in degraded mode (no database storage). Ensure MongoDB is running for metrics, history, and feedback features.")

    @classmethod
    async def disconnect_db(cls):
        if cls.client:
            cls.client.close()
            logger.info("MongoDB connection closed.")

def get_database():
    return Database.db
