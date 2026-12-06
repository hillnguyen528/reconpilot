"""Stage registry theo thứ tự chạy (0 = init nội bộ trong pipeline)."""
from .active import Crawl, Http, Ports
from .diff import Diff
from .discovery import Dns, ScopeFilter, Subdomains
from .validate import Validate
from .vulns import TlsHeaders, Vulns

ALL_STAGES = [Subdomains, Dns, ScopeFilter, Ports, Http, Crawl, Vulns, TlsHeaders, Validate, Diff]
STAGE_NAMES = [s.name for s in ALL_STAGES]
