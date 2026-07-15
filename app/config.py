from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    # LLM Provider Configuration
    LLM_PROVIDER: str = "mock"  # Options: "google", "openai", "mock"
    MODEL_NAME: str = "gemini-1.5-flash"  # e.g., "gemini-1.5-flash", "gpt-4o"
    
    # API Keys (optional if using mock mode)
    GEMINI_API_KEY: Optional[str] = None
    OPENAI_API_KEY: Optional[str] = None
    
    # Vector DB settings
    VECTOR_DB_PATH: str = "./mock_vector_db"
    
    # App Settings
    ENVIRONMENT: str = "development"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

settings = Settings()
