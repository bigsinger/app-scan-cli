import logging
import sys


_androguard_logging_configured = False


def setup_logger(name: str = "app-scan-cli", level: int = logging.INFO) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(level)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S"
        ))
        logger.addHandler(handler)
    return logger


def configure_androguard_logging(level: str = "CRITICAL"):
    """Keep androguard/loguru output from overwhelming normal CLI results."""
    global _androguard_logging_configured
    if _androguard_logging_configured:
        return
    try:
        from loguru import logger as loguru_logger

        loguru_logger.remove()
        loguru_logger.add(sys.stderr, level=level)
        _androguard_logging_configured = True
    except (ImportError, ValueError):
        pass
