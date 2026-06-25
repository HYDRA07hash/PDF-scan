import os
from flask import Flask, jsonify
from flask_cors import CORS

from pdfscan_core.config import Config
from pdfscan_core.logging_config import setup_logging
from pdfscan_core.limiter import limiter
from pdfscan_core.cleanup import cleanup_old_uploads

def create_app(config_class=Config) -> Flask:
    """
    Application factory pattern to initialize the Flask instance,
    load configurations, configure CORS policies, configure logging,
    apply rate-limiting configurations, run startup uploads directory cleanup,
    and register blueprints.
    """
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    
    # Load configuration
    app.config.from_object(config_class)

    # Ensure necessary folders exist
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.config["REPORTS_FOLDER"], exist_ok=True)
    os.makedirs(app.config["LOGS_FOLDER"], exist_ok=True)

    # Initialize logging rotating files setup
    setup_logging(app.config["LOGS_FOLDER"])
    app.logger.info("Structured logging initialized.")

    # Initialize rate limiting
    limiter.init_app(app)
    app.logger.info("Rate limiting initialized.")

    # Initialize CORS configuration using environmental variable list
    allowed_origins = app.config["ALLOWED_ORIGINS"]
    origins_list = [o.strip() for o in allowed_origins.split(",") if o.strip()]
    if not origins_list:
        origins_list = ["http://localhost:5000"]
    
    CORS(app, origins=origins_list)
    app.logger.info("CORS configuration set up with origins: %s", origins_list)

    # Run uploads directory cleanup task on startup (1-hour files)
    try:
        cleanup_old_uploads(app.config["UPLOAD_FOLDER"])
    except Exception as e:
        app.logger.error("Failed to run startup uploads cleanup: %s", e)

    # Register blueprints
    from pdfscan_core.routes import main_bp
    app.register_blueprint(main_bp)
    app.logger.info("Application routes registered.")

    # Global handler for rate limit exceeded across the application
    @app.errorhandler(429)
    def global_rate_limit_handler(e):
        return jsonify({"error": "Rate limit exceeded. Maximum 10 scans per minute."}), 429

    return app
