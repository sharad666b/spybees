"""
HexaVault Worker - Persistent Redis-backed job consumer.

This worker:
    - Blocks indefinitely on Redis BRPOP
    - Consumes jobs from configured queues
    - Handles graceful shutdown via SIGTERM/SIGINT
    - Never exits when idle
    - Reconnects to Redis on connection loss
"""

import json
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Optional

from redis import Redis
from redis.exceptions import ConnectionError, TimeoutError

from config import config
from logger import logger
from executor import executor
from job_state import job_store
from db import init_db


class HealthHandler(BaseHTTPRequestHandler):
    """Health check HTTP handler for container orchestration."""

    def do_GET(self):
        if self.path == "/health":
            counts = job_store.count_by_status()
            response = {
                "status": "healthy",
                "worker_id": config.worker_id,
                "jobs": counts,
            }
            body = json.dumps(response).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        # Suppress HTTP access logs
        pass


class HexaVaultWorker:
    """
    Persistent Redis-backed worker for HexaVault.

    Main Loop Behavior:
        1. Initialize database connection (required)
        2. Start health check server
        3. Enter main loop (runs until shutdown signal)
        4. In main loop:
           a. Connect to Redis (retry indefinitely)
           b. BRPOP from queues (blocks until job or timeout)
           c. Process job via JobExecutor
           d. On Redis error: reconnect and continue
        5. On shutdown: close connections, log stats, exit

    The worker NEVER exits due to:
        - Idle queues (BRPOP blocks)
        - Redis connection loss (reconnects)
        - Individual job failures (logs and continues)

    The worker ONLY exits on:
        - SIGTERM/SIGINT (graceful shutdown)
        - Database initialization failure (fatal)
    """

    def __init__(self):
        self.running = False
        self.worker_id = config.worker_id
        self.queues = config.queues
        self.redis: Optional[Redis] = None
        self.health_server: Optional[HTTPServer] = None
        self.health_thread: Optional[threading.Thread] = None

    def connect_redis(self) -> bool:
        """
        Connect to Redis server.

        Returns:
            True if connected, False otherwise
        """
        try:
            self.redis = Redis.from_url(
                config.redis_url,
                decode_responses=True,
                socket_connect_timeout=5,
                socket_timeout=30,  # Longer timeout for BRPOP
            )
            self.redis.ping()
            logger.info("Connected to Redis", url=config.redis_url)
            return True
        except ConnectionError as e:
            logger.error("Failed to connect to Redis", error=str(e))
            return False

    def init_database(self) -> bool:
        """
        Initialize database connection and schema.

        Returns:
            True if successful, False otherwise (fatal error)
        """
        try:
            init_db()
            logger.info("Database initialized")
            return True
        except Exception as e:
            logger.error("Failed to initialize database", error=str(e))
            return False

    def start_health_server(self) -> None:
        """Start the health check HTTP server in a daemon thread."""
        try:
            self.health_server = HTTPServer(("0.0.0.0", config.health_port), HealthHandler)
            self.health_thread = threading.Thread(
                target=self.health_server.serve_forever,
                daemon=True,
            )
            self.health_thread.start()
            logger.info("Health server started", port=config.health_port)
        except Exception as e:
            logger.error("Failed to start health server", error=str(e))

    def fetch_job(self) -> Optional[tuple]:
        """
        Fetch a job from Redis queues using BRPOP.

        Blocks until a job is available or timeout expires.

        Returns:
            Tuple of (queue_name, raw_payload) or None on timeout/error
        """
        if not self.redis:
            return None
        try:
            # BRPOP blocks until a job is available or timeout
            result = self.redis.brpop(self.queues, timeout=config.brpop_timeout)
            if result:
                queue_name, raw_payload = result
                return (queue_name, raw_payload)
            return None
        except (ConnectionError, TimeoutError) as e:
            logger.error("Redis connection error during BRPOP", error=str(e))
            # Signal that reconnection is needed
            self.redis = None
            return None

    def process_job(self, queue_name: str, raw_payload: str) -> None:
        """
        Process a job from the queue.

        Parses the payload and delegates to JobExecutor.
        Errors are logged but do not stop the worker.
        """
        logger.debug("Received job from queue", queue=queue_name)
        payload = executor.parse_job_payload(raw_payload)
        if not payload:
            logger.error("Skipping invalid job payload")
            return
        try:
            executor.execute(payload)
        except Exception as e:
            # Log but don't crash - worker must continue
            logger.error("Unhandled exception in job execution", error=str(e))

    def _wait_for_redis(self) -> None:
        """
        Wait for Redis connection, retrying indefinitely.

        Uses exponential backoff with a maximum delay.
        Only exits when connected or shutdown requested.
        """
        retry_delay = 1
        max_delay = 30

        while self.running and not self.redis:
            if self.connect_redis():
                return

            logger.warn(
                "Redis not available, retrying",
                retry_delay=retry_delay,
            )
            time.sleep(retry_delay)

            # Exponential backoff with cap
            retry_delay = min(retry_delay * 2, max_delay)

    def run(self) -> None:
        """
        Main worker loop.

        This method blocks indefinitely until shutdown is requested.
        It handles:
            - Redis connection/reconnection
            - Job fetching and processing
            - Error recovery

        The loop structure:
            while running:
                ensure_redis_connected()
                job = fetch_job()  # blocks on BRPOP
                if job:
                    process_job(job)
        """
        self.running = True
        logger.info(
            "Worker starting",
            worker_id=self.worker_id,
            queues=",".join(self.queues),
        )

        # Start health check server
        self.start_health_server()

        # Initialize database (fatal if fails)
        if not self.init_database():
            logger.error("Cannot start without database connection")
            self.running = False
            return

        logger.info("Worker ready, entering main loop")

        # ============================================================
        # MAIN LOOP - runs until shutdown signal
        # ============================================================
        while self.running:
            # Ensure Redis connection
            if not self.redis:
                self._wait_for_redis()
                if not self.running:
                    break
                logger.info("Worker listening for jobs", queues=",".join(self.queues))

            # Fetch job (blocks on BRPOP)
            try:
                result = self.fetch_job()
                if result:
                    queue_name, raw_payload = result
                    self.process_job(queue_name, raw_payload)
                # If result is None, either timeout or error
                # Loop continues - BRPOP will block again
            except Exception as e:
                logger.error("Error in main loop", error=str(e))
                time.sleep(1)  # Brief pause before retry

        # ============================================================
        # SHUTDOWN
        # ============================================================
        logger.info("Worker stopped")

    def shutdown(self) -> None:
        """
        Initiate graceful shutdown.

        Called by signal handlers (SIGTERM/SIGINT).
        Stops the main loop and closes connections.
        """
        logger.info("Shutdown signal received")
        self.running = False

        # Stop health server
        if self.health_server:
            self.health_server.shutdown()
            logger.info("Health server stopped")

        # Close Redis connection
        if self.redis:
            try:
                self.redis.close()
                logger.info("Redis connection closed")
            except Exception:
                pass

        # Log final statistics
        counts = job_store.count_by_status()
        logger.info("Final job statistics", **counts)
