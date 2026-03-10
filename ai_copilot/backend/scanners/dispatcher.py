import shutil
from scanners.nmap_scanner import NmapScanner
from scanners.nuclei_scanner import NucleiScanner
from scanners.subfinder_scanner import SubfinderScanner
from scanners.amass_scanner import AmassScanner
from scanners.httpx_scanner import HttpxScanner
from scanners.nikto_scanner import NiktoScanner

_REGISTRY = {
    "nmap":      NmapScanner(),
    "nuclei":    NucleiScanner(),
    "subfinder": SubfinderScanner(),
    "amass":     AmassScanner(),
    "httpx":     HttpxScanner(),
    "nikto":     NiktoScanner(),
}


def get_scanner(name: str):
    return _REGISTRY.get(name)


def available_scanners() -> list[str]:
    return [name for name, s in _REGISTRY.items() if s.is_available()]


def all_scanners() -> list[str]:
    return list(_REGISTRY.keys())
