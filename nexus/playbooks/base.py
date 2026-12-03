"""
Base playbook interface.
"""
import abc
from ..state import SOCState


class BasePlaybook(abc.ABC):
    """Abstract base class for all incident response playbooks."""
    
    @abc.abstractmethod
    def execute(self, state: SOCState, dry_run: bool = True) -> str:
        """
        Execute the playbook mitigation steps.
        
        Args:
            state: The current SOCState containing alert details
            dry_run: If True, do not perform actual system changes
            
        Returns:
            A string summarizing the actions taken
        """
        pass
