"""CBOM (Cryptographic Bill of Materials) Generation Package

This package provides cryptographic asset discovery and CBOM generation capabilities
following the CycloneDX specification for standardized cryptographic asset documentation.
"""

__version__ = "1.0.0"
__author__ = "Armor Platform Team"

from armortools.cbom import controller
from armortools.cbom import methods
from armortools.cbom import service

__all__ = ["controller", "methods", "service"]
