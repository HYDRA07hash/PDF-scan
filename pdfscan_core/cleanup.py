import os
import time
import logging

logger = logging.getLogger(__name__)

def cleanup_old_uploads(upload_folder: str, max_age_seconds: int = 3600) -> None:
    """
    Scans the uploads directory and deletes files that have a modification time
    older than the specified age limit.
    
    Args:
        upload_folder: Path to the directory where uploads are stored.
        max_age_seconds: Maximum allowed age for files in seconds (default: 3600, or 1 hour).
    """
    if not os.path.exists(upload_folder):
        logger.info("Upload folder %s does not exist. Skipping cleanup.", upload_folder)
        return

    logger.info("Starting cleanup of old files in %s...", upload_folder)
    now = time.time()
    deleted_count = 0

    for filename in os.listdir(upload_folder):
        filepath = os.path.join(upload_folder, filename)
        if os.path.isfile(filepath):
            try:
                mtime = os.path.getmtime(filepath)
                if now - mtime > max_age_seconds:
                    os.remove(filepath)
                    deleted_count += 1
                    logger.info("Removed orphaned upload file: %s", filename)
            except Exception as e:
                logger.error("Error deleting file %s during cleanup: %s", filepath, e)

    logger.info("Uploads cleanup completed. Total files deleted: %d", deleted_count)
