import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "secret123")
    SENDGRID_API_KEY = os.getenv("SENDGRID_API_KEY")
    BATCH_SIZE = 50
    DELAY = 2
    # PostgreSQL on Render, SQLite locally
    DATABASE_URL = os.getenv("DATABASE_URL")