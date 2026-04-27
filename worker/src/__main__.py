"""
HexaVault Worker Entry Point.

Starts the persistent worker and handles graceful shutdown.
The worker blocks indefinitely on Redis BRPOP - no keep-alive hack needed.
"""

import signal

from worker import HexaVaultWorker
from logger import logger


def main():
    worker = HexaVaultWorker()

    def shutdown_handler(signum, frame):
        """Handle SIGTERM/SIGINT for graceful shutdown."""
        sig_name = "SIGTERM" if signum == signal.SIGTERM else "SIGINT"
        logger.info(f"Received {sig_name}, initiating shutdown")
        worker.shutdown()

    # Register signal handlers
    signal.signal(signal.SIGTERM, shutdown_handler)
    signal.signal(signal.SIGINT, shutdown_handler)

    # 🔒 This must block indefinitely
    worker.run()


if __name__ == "__main__":
    main()
