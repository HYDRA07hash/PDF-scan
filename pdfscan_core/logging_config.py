import os
import sys
import logging
from logging.handlers import RotatingFileHandler

def setup_logging(logs_folder: str) -> None:
    """
    Sets up application-wide logging using standard library.
    Logs INFO level messages to both stdout and a rotating file handler inside logs_folder.
    """
    os.makedirs(logs_folder, exist_ok=True)
    log_path = os.path.join(logs_folder, "pdfscan.log")

    log_format = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    formatter = logging.Formatter(log_format)

    # Rotating File Handler: max 10MB per file, keeping 3 backups
    file_handler = RotatingFileHandler(log_path, maxBytes=10485760, backupCount=3, encoding="utf-8")
    file_handler.setFormatter(formatter)
    file_handler.setLevel(logging.INFO)

    # Stream Handler: writing to standard out
    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    stream_handler.setLevel(logging.INFO)

    # Setup the root logger configuration
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    
    # Clear existing handlers if any to avoid duplication in hot reloads
    root_logger.handlers.clear()
    root_logger.addHandler(file_handler)
    root_logger.addHandler(stream_handler)
