"""Main entry point for backend API."""
from backend.api.main import app
from backend.config import Config
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

if __name__ == '__main__':
    logger.info(f"Starting Security Triage API on {Config.API_HOST}:{Config.API_PORT}")
    app.run(host=Config.API_HOST, port=Config.API_PORT, debug=Config.DEBUG)

