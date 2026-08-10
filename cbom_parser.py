"""CBOM Parser – handles CycloneDX CBOM in both JSON and XML formats.

Produces a normalised `CBOMReport` data model that the rest of the framework consumes.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# ── Data models ────────────────────────────────────────────────────────

@dataclass
class AlgorithmProperties:
    primitive: str = ""
    parameter_set: str = ""
    mode: str = ""
    curve: str = ""
    crypto_functions: list[str] = field(default_factory=list)


@dataclass
class CertificateProperties:
    subject_name: str = ""
    issuer_name: str = ""
    not_valid_before: str = ""
    not_valid_after: str = ""
    signature_algorithm_ref: str = ""
    subject_public_key_ref: str = ""


@dataclass
class ProtocolProperties:
    protocol_type: str = ""
    version: str = ""
    cipher_suites: list[str] = field(default_factory=list)


@dataclass
class RelatedCryptoMaterialProperties:
    material_type: str = ""
    size: int = 0


@dataclass
class CryptoComponent:
    bom_ref: str = ""
    name: str = ""
    component_type: str = ""          # "cryptographic-asset", "library", etc.
    asset_type: str = ""              # "algorithm", "certificate", "protocol", "related-crypto-material"
    version: str = ""
    description: str = ""
    algorithm_props: AlgorithmProperties | None = None
    certificate_props: CertificateProperties | None = None
    protocol_props: ProtocolProperties | None = None
    crypto_material_props: RelatedCryptoMaterialProperties | None = None
    oid: str = ""


@dataclass
class Dependency:
    ref: str
    depends_on: list[str] = field(default_factory=list)


@dataclass
class CBOMMetadata:
    timestamp: str = ""
    app_name: str = ""
    app_version: str = ""
    app_description: str = ""
    app_bom_ref: str = ""


@dataclass
class CBOMReport:
    """Normalised representation of a CycloneDX CBOM."""
    metadata: CBOMMetadata = field(default_factory=CBOMMetadata)
    components: list[CryptoComponent] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    source_file: str = ""

    # ── convenience look-ups ──
    def algorithms(self) -> list[CryptoComponent]:
        return [c for c in self.components if c.asset_type == "algorithm"]

    def certificates(self) -> list[CryptoComponent]:
        return [c for c in self.components if c.asset_type == "certificate"]

    def protocols(self) -> list[CryptoComponent]:
        return [c for c in self.components if c.asset_type == "protocol"]

    def libraries(self) -> list[CryptoComponent]:
        return [c for c in self.components if c.component_type == "library"]

    def component_by_ref(self, ref: str) -> CryptoComponent | None:
        for c in self.components:
            if c.bom_ref == ref:
                return c
        return None

    def dependents_of(self, ref: str) -> list[str]:
        """Return bom-refs that *depend on* the given ref."""
        result: list[str] = []
        for dep in self.dependencies:
            if ref in dep.depends_on:
                result.append(dep.ref)
        return result

    def summary_text(self) -> str:
        """Return a human-readable inventory summary."""
        lines = [
            f"Application: {self.metadata.app_name} v{self.metadata.app_version}",
            f"Total components: {len(self.components)}",
            f"  Algorithms: {len(self.algorithms())}",
            f"  Certificates: {len(self.certificates())}",
            f"  Protocols: {len(self.protocols())}",
            f"  Libraries: {len(self.libraries())}",
        ]
        return "\n".join(lines)


# ── JSON Parser ────────────────────────────────────────────────────────

def _parse_algo_props_json(props: dict[str, Any]) -> AlgorithmProperties:
    ap = props.get("algorithmProperties", {})
    funcs = ap.get("cryptoFunctions", [])
    if isinstance(funcs, str):
        funcs = [funcs]
    return AlgorithmProperties(
        primitive=ap.get("primitive", ""),
        parameter_set=ap.get("parameterSetIdentifier", ""),
        mode=ap.get("mode", ""),
        curve=ap.get("curve", ""),
        crypto_functions=funcs,
    )


def _parse_cert_props_json(props: dict[str, Any]) -> CertificateProperties:
    cp = props.get("certificateProperties", {})
    return CertificateProperties(
        subject_name=cp.get("subjectName", ""),
        issuer_name=cp.get("issuerName", ""),
        not_valid_before=cp.get("notValidBefore", ""),
        not_valid_after=cp.get("notValidAfter", ""),
        signature_algorithm_ref=cp.get("signatureAlgorithmRef", ""),
        subject_public_key_ref=cp.get("subjectPublicKeyRef", ""),
    )


def _parse_protocol_props_json(props: dict[str, Any]) -> ProtocolProperties:
    pp = props.get("protocolProperties", {})
    suites = pp.get("cipherSuites", [])
    suite_names = [s["name"] if isinstance(s, dict) else s for s in suites]
    return ProtocolProperties(
        protocol_type=pp.get("type", ""),
        version=pp.get("version", ""),
        cipher_suites=suite_names,
    )


# Map non-standard primitives from HPE Armor / other tools to CycloneDX standard
_PRIMITIVE_NORMALIZATION = {
    "kex": "key-agree",
    "encryption": "block-cipher",
    "host-key": "signature",
    "key-exchange": "key-agree",
}


def _parse_component_json(comp: dict[str, Any]) -> CryptoComponent:
    crypto = comp.get("cryptoProperties", {})
    asset_type = crypto.get("assetType", "")

    # Resolve name: try top-level name first, fall back to algorithmProperties.algorithmName
    name = comp.get("name", "")
    if not name or name.startswith("key@") or name.startswith("secret-key@"):
        ap = crypto.get("algorithmProperties", {})
        name = ap.get("algorithmName", name or "")

    cc = CryptoComponent(
        bom_ref=comp.get("bom-ref", ""),
        name=name,
        component_type=comp.get("type", ""),
        asset_type=asset_type,
        version=comp.get("version", ""),
        description=comp.get("description", ""),
        oid=crypto.get("oid", ""),
    )

    if asset_type == "algorithm":
        cc.algorithm_props = _parse_algo_props_json(crypto)
        # Normalize non-standard primitives
        if cc.algorithm_props and cc.algorithm_props.primitive in _PRIMITIVE_NORMALIZATION:
            cc.algorithm_props.primitive = _PRIMITIVE_NORMALIZATION[cc.algorithm_props.primitive]
    elif asset_type == "certificate":
        cc.certificate_props = _parse_cert_props_json(crypto)
    elif asset_type == "protocol":
        cc.protocol_props = _parse_protocol_props_json(crypto)
    elif asset_type == "related-crypto-material":
        rcm = crypto.get("relatedCryptoMaterialProperties", {})
        cc.crypto_material_props = RelatedCryptoMaterialProperties(
            material_type=rcm.get("type", ""),
            size=int(rcm.get("size", 0)),
        )

    if not asset_type and cc.component_type == "library":
        pass  # libraries don't have cryptoProperties

    return cc


def parse_json(path: str | Path) -> CBOMReport:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    meta = data.get("metadata", {})
    app = meta.get("component", {})

    # Resolve app name: try component.name, fall back to properties or filename
    app_name = app.get("name", "")
    if not app_name:
        # Try to extract from metadata.properties (e.g., gitUrl)
        for prop in meta.get("properties", []):
            if prop.get("name") in ("gitUrl", "target-url"):
                app_name = prop.get("value", "").rstrip("/").split("/")[-1]
                break
        if not app_name:
            app_name = Path(path).stem  # Use filename as last resort

    report = CBOMReport(
        metadata=CBOMMetadata(
            timestamp=meta.get("timestamp", ""),
            app_name=app_name,
            app_version=app.get("version", ""),
            app_description=app.get("description", ""),
            app_bom_ref=app.get("bom-ref", "") or f"app-{app_name.lower().replace(' ', '-')}",
        ),
        source_file=str(path),
    )

    for comp in data.get("components", []):
        report.components.append(_parse_component_json(comp))

    for dep in data.get("dependencies", []):
        depends = dep.get("dependsOn", dep.get("dependency", []))
        if isinstance(depends, str):
            depends = [depends]
        report.dependencies.append(Dependency(ref=dep["ref"], depends_on=depends))

    return report


# ── XML Parser ─────────────────────────────────────────────────────────

CDX_NS = "http://cyclonedx.org/schema/bom/1.6"


def _ns(tag: str) -> str:
    return f"{{{CDX_NS}}}{tag}"


def _text(el: ET.Element | None, tag: str, ns: bool = True) -> str:
    child = el.find(_ns(tag) if ns else tag) if el is not None else None
    return (child.text or "").strip() if child is not None else ""


def _parse_algo_props_xml(crypto_el: ET.Element) -> AlgorithmProperties:
    ap_el = crypto_el.find(_ns("algorithmProperties"))
    funcs: list[str] = []
    if ap_el is not None:
        cf_el = ap_el.find(_ns("cryptoFunctions"))
        if cf_el is not None:
            funcs = [f.text.strip() for f in cf_el.findall(_ns("cryptoFunction")) if f.text]
    return AlgorithmProperties(
        primitive=_text(ap_el, "primitive") if ap_el is not None else "",
        parameter_set=_text(ap_el, "parameterSetIdentifier") if ap_el is not None else "",
        mode=_text(ap_el, "mode") if ap_el is not None else "",
        curve=_text(ap_el, "curve") if ap_el is not None else "",
        crypto_functions=funcs,
    )


def _parse_cert_props_xml(crypto_el: ET.Element) -> CertificateProperties:
    cp_el = crypto_el.find(_ns("certificateProperties"))
    if cp_el is None:
        return CertificateProperties()
    return CertificateProperties(
        subject_name=_text(cp_el, "subjectName"),
        issuer_name=_text(cp_el, "issuerName"),
        not_valid_before=_text(cp_el, "notValidBefore"),
        not_valid_after=_text(cp_el, "notValidAfter"),
        signature_algorithm_ref=_text(cp_el, "signatureAlgorithmRef"),
        subject_public_key_ref=_text(cp_el, "subjectPublicKeyRef"),
    )


def _parse_protocol_props_xml(crypto_el: ET.Element) -> ProtocolProperties:
    pp_el = crypto_el.find(_ns("protocolProperties"))
    if pp_el is None:
        return ProtocolProperties()
    suites: list[str] = []
    cs_el = pp_el.find(_ns("cipherSuites"))
    if cs_el is not None:
        for suite in cs_el.findall(_ns("cipherSuite")):
            name = _text(suite, "name")
            if name:
                suites.append(name)
    return ProtocolProperties(
        protocol_type=_text(pp_el, "type"),
        version=_text(pp_el, "version"),
        cipher_suites=suites,
    )


def _parse_component_xml(comp_el: ET.Element) -> CryptoComponent:
    crypto_el = comp_el.find(_ns("cryptoProperties"))
    asset_type = _text(crypto_el, "assetType") if crypto_el is not None else ""

    cc = CryptoComponent(
        bom_ref=comp_el.get("bom-ref", ""),
        name=_text(comp_el, "name"),
        component_type=comp_el.get("type", ""),
        asset_type=asset_type,
        version=_text(comp_el, "version"),
        description=_text(comp_el, "description"),
        oid=_text(crypto_el, "oid") if crypto_el is not None else "",
    )

    if crypto_el is not None:
        if asset_type == "algorithm":
            cc.algorithm_props = _parse_algo_props_xml(crypto_el)
        elif asset_type == "certificate":
            cc.certificate_props = _parse_cert_props_xml(crypto_el)
        elif asset_type == "protocol":
            cc.protocol_props = _parse_protocol_props_xml(crypto_el)
        elif asset_type == "related-crypto-material":
            rcm_el = crypto_el.find(_ns("relatedCryptoMaterialProperties"))
            if rcm_el is not None:
                cc.crypto_material_props = RelatedCryptoMaterialProperties(
                    material_type=_text(rcm_el, "type"),
                    size=int(_text(rcm_el, "size") or 0),
                )

    return cc


def parse_xml(path: str | Path) -> CBOMReport:
    tree = ET.parse(str(path))
    root = tree.getroot()

    meta_el = root.find(_ns("metadata"))
    app_el = meta_el.find(_ns("component")) if meta_el is not None else None

    report = CBOMReport(
        metadata=CBOMMetadata(
            timestamp=_text(meta_el, "timestamp") if meta_el is not None else "",
            app_name=_text(app_el, "name") if app_el is not None else "",
            app_version=_text(app_el, "version") if app_el is not None else "",
            app_description=_text(app_el, "description") if app_el is not None else "",
            app_bom_ref=app_el.get("bom-ref", "") if app_el is not None else "",
        ),
        source_file=str(path),
    )

    components_el = root.find(_ns("components"))
    if components_el is not None:
        for comp_el in components_el.findall(_ns("component")):
            report.components.append(_parse_component_xml(comp_el))

    deps_el = root.find(_ns("dependencies"))
    if deps_el is not None:
        for dep_el in deps_el.findall(_ns("dependency")):
            ref = dep_el.get("ref", "")
            depends = [d.get("ref", "") for d in dep_el.findall(_ns("dependency"))]
            report.dependencies.append(Dependency(ref=ref, depends_on=depends))

    return report


# ── Auto-detect format ─────────────────────────────────────────────────

def parse_cbom(path: str | Path) -> CBOMReport:
    """Parse a CBOM file (JSON or XML) and return a normalised CBOMReport."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"CBOM file not found: {path}")

    suffix = p.suffix.lower()
    if suffix == ".json":
        return parse_json(p)
    elif suffix in (".xml", ".cdx"):
        return parse_xml(p)
    else:
        # Try JSON first, fall back to XML
        try:
            return parse_json(p)
        except (json.JSONDecodeError, KeyError):
            return parse_xml(p)
