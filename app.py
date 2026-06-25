import os
from pdfscan_core import create_app

# Instantiate the Flask application from the package factory
app = create_app()

if __name__ == "__main__":
    # Load running environment variables
    port = int(os.environ.get("PORT", 5000))
    debug = app.config.get("FLASK_DEBUG", "false").lower() == "true"
    
    app.run(host="0.0.0.0", port=port, debug=debug)
