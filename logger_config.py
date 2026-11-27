import logging
from pathlib import Path

LOGGER_NAME = "syntecxhub.port_scanner"
DEFAULT_LOG_FILE = "scan_results.log"

logger = logging.getLogger(LOGGER_NAME)
logger.setLevel(logging.DEBUG)
logger.propagate = False


def get_logger() -> logging.Logger:
    return logger


def configure_logging(verbose=False, log_file=DEFAULT_LOG_FILE):
    logger.handlers.clear()

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-7s | %(message)s",
        datefmt="%H:%M:%S",
    )

    console = logging.StreamHandler()
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(formatter)
    logger.addHandler(console)

    try:
        file_handler = logging.FileHandler(log_file, mode="a", encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        logger.debug("Log file: %s", Path(log_file).resolve())
    except OSError as exc:
        logger.warning("Could not open log file '%s': %s", log_file, exc)

    return logger
