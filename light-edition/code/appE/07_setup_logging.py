# config/logging_config.py
import structlog
from structlog.processors import JSONRenderer, TimeStamper

def setup_logging():
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            JSONRenderer()
        ],
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    return structlog.get_logger()

# Usage in your agents
logger = setup_logging()
logger.info("agent_decision", 
           agent_id="detector_001",
           confidence=0.92,
           action="isolate_host",
           risk_score=0.78)
