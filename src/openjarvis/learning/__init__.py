"""Learning primitive -- router policies, reward functions, learning."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from openjarvis.learning._stubs import (
        QueryAnalyzer,
        RewardFunction,
        RouterPolicy,
        RoutingContext,
    )
    from openjarvis.learning.agents.agent_evolver import AgentConfigEvolver
    from openjarvis.learning.dsa_engine import (
        DEFAULT_PATTERNS,
        REVISION_INTERVAL_DAYS,
        DebugDrill,
        DSAEngine,
        DSAProblem,
        Revision,
    )
    from openjarvis.learning.learning_orchestrator import LearningOrchestrator
    from openjarvis.learning.optimize.llm_optimizer import LLMOptimizer
    from openjarvis.learning.optimize.optimizer import OptimizationEngine
    from openjarvis.learning.optimize.store import OptimizationStore
    from openjarvis.learning.routing.complexity import (
        ComplexityQueryAnalyzer,
        score_complexity,
    )
    from openjarvis.learning.routing.heuristic_reward import HeuristicRewardFunction
    from openjarvis.learning.routing.router import (
        HeuristicRouter,
        build_routing_context,
    )
    from openjarvis.learning.training.data import TrainingDataMiner
    from openjarvis.learning.training.lora import (
        HAS_TORCH,
        LoRATrainer,
        LoRATrainingConfig,
    )

_LAZY_IMPORTS: dict[str, tuple[str, str]] = {
    "AgentConfigEvolver": (
        "openjarvis.learning.agents.agent_evolver",
        "AgentConfigEvolver",
    ),
    "ComplexityQueryAnalyzer": (
        "openjarvis.learning.routing.complexity",
        "ComplexityQueryAnalyzer",
    ),
    "DEFAULT_PATTERNS": ("openjarvis.learning.dsa_engine", "DEFAULT_PATTERNS"),
    "DSAEngine": ("openjarvis.learning.dsa_engine", "DSAEngine"),
    "DSAProblem": ("openjarvis.learning.dsa_engine", "DSAProblem"),
    "DebugDrill": ("openjarvis.learning.dsa_engine", "DebugDrill"),
    "HAS_TORCH": ("openjarvis.learning.training.lora", "HAS_TORCH"),
    "HeuristicRewardFunction": (
        "openjarvis.learning.routing.heuristic_reward",
        "HeuristicRewardFunction",
    ),
    "HeuristicRouter": ("openjarvis.learning.routing.router", "HeuristicRouter"),
    "LLMOptimizer": ("openjarvis.learning.optimize.llm_optimizer", "LLMOptimizer"),
    "LearningOrchestrator": (
        "openjarvis.learning.learning_orchestrator",
        "LearningOrchestrator",
    ),
    "LoRATrainer": ("openjarvis.learning.training.lora", "LoRATrainer"),
    "LoRATrainingConfig": (
        "openjarvis.learning.training.lora",
        "LoRATrainingConfig",
    ),
    "OptimizationEngine": (
        "openjarvis.learning.optimize.optimizer",
        "OptimizationEngine",
    ),
    "OptimizationStore": ("openjarvis.learning.optimize.store", "OptimizationStore"),
    "QueryAnalyzer": ("openjarvis.learning._stubs", "QueryAnalyzer"),
    "REVISION_INTERVAL_DAYS": (
        "openjarvis.learning.dsa_engine",
        "REVISION_INTERVAL_DAYS",
    ),
    "Revision": ("openjarvis.learning.dsa_engine", "Revision"),
    "RewardFunction": ("openjarvis.learning._stubs", "RewardFunction"),
    "RouterPolicy": ("openjarvis.learning._stubs", "RouterPolicy"),
    "RoutingContext": ("openjarvis.learning._stubs", "RoutingContext"),
    "TrainingDataMiner": ("openjarvis.learning.training.data", "TrainingDataMiner"),
    "build_routing_context": (
        "openjarvis.learning.routing.router",
        "build_routing_context",
    ),
    "score_complexity": ("openjarvis.learning.routing.complexity", "score_complexity"),
}


def ensure_registered() -> None:
    """Ensure all learning policies are registered in RouterPolicyRegistry."""
    from openjarvis.learning.routing.heuristic_policy import (
        ensure_registered as _reg_heuristic,
    )

    _reg_heuristic()

    from openjarvis.learning.routing.learned_router import (
        ensure_registered as _reg_learned,
    )

    _reg_learned()

    # Intelligence training (optional deps)
    try:
        import openjarvis.learning.intelligence  # noqa: F401
    except ImportError:
        pass

    # Orchestrator-specific training (optional deps)
    try:
        import openjarvis.learning.intelligence.orchestrator  # noqa: F401
    except ImportError:
        pass

    # Agent optimizers (optional deps)
    try:
        import openjarvis.learning.agents.dspy_optimizer  # noqa: F401
    except ImportError:
        pass
    try:
        import openjarvis.learning.agents.gepa_optimizer  # noqa: F401
    except ImportError:
        pass
    try:
        import openjarvis.learning.agents.ace_optimizer  # noqa: F401
    except ImportError:
        pass


def __getattr__(name: str) -> Any:
    target = _LAZY_IMPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(__all__) | set(globals()))


__all__ = [
    "AgentConfigEvolver",
    "ComplexityQueryAnalyzer",
    "DEFAULT_PATTERNS",
    "DSAEngine",
    "DSAProblem",
    "DebugDrill",
    "HAS_TORCH",
    "HeuristicRewardFunction",
    "HeuristicRouter",
    "LLMOptimizer",
    "LearningOrchestrator",
    "LoRATrainer",
    "LoRATrainingConfig",
    "OptimizationEngine",
    "OptimizationStore",
    "QueryAnalyzer",
    "REVISION_INTERVAL_DAYS",
    "Revision",
    "RewardFunction",
    "RouterPolicy",
    "RoutingContext",
    "TrainingDataMiner",
    "build_routing_context",
    "ensure_registered",
    "score_complexity",
]
