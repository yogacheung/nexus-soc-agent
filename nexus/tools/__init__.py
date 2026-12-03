"""SOC integration tools subpackage."""
from .firewall import FirewallTool
from .mitre import MITRETool

__all__ = ["FirewallTool", "MITRETool"]

try:
    from .virustotal import VirusTotalTool
    __all__.append("VirusTotalTool")
except ImportError:
    pass

try:
    from .shodan import ShodanTool
    __all__.append("ShodanTool")
except ImportError:
    pass
