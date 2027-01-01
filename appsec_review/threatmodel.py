"""STRIDE threat modelling from an architecture description.

Source scanning answers "what is wrong in this code". This module answers the
other half of a review: "what could go wrong in this design".

The input is a small description of the system: the components, the trust
boundary each one sits in, and the data flows between them, with the controls
that are actually stated. From that the model derives which STRIDE categories
apply, per data flow and per component, with a mitigation for each one.

Applicability is reasoned, not templated. A category is raised only when the
condition that makes it real is present in the description, and a category that
a stated control already covers is reported as addressed instead of raised. A
model that flags all six categories on every element is a wall of boilerplate,
and reviewers stop reading it.

Input format (JSON; YAML as well when PyYAML is installed)::

    {
      "system": "Payments API",
      "description": "One line about what the system does.",
      "trust_boundaries": ["internet", "dmz", "internal"],
      "components": [
        {"name": "api", "type": "service", "boundary": "dmz",
         "internet_facing": true, "authenticates": true,
         "stores": ["pii"], "controls": ["input validation", "rate limiting"]}
      ],
      "data_flows": [
        {"from": "web-client", "to": "api", "data": ["user credentials"],
         "protocol": "HTTPS", "authenticated": true, "encrypted": true,
         "logged": false}
      ]
    }

Trust boundaries are listed from least to most trusted, so a flow that moves
right to left is leaving a more trusted zone and one that moves left to right is
entering one.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Severity

CATEGORIES: dict[str, str] = {
    "S": "Spoofing",
    "T": "Tampering",
    "R": "Repudiation",
    "I": "Information disclosure",
    "D": "Denial of service",
    "E": "Elevation of privilege",
}

COMPONENT_KINDS = (
    "browser-client",
    "mobile-client",
    "service",
    "datastore",
    "queue",
    "external",
)

#: Words that make a data element worth protecting.
SENSITIVE_TOKENS = (
    "credential",
    "password",
    "passphrase",
    "secret",
    "token",
    "session",
    "api key",
    "pii",
    "personal",
    "payment",
    "card",
    "health",
    "kyc",
    "address",
    "email",
    "phone",
)

#: Control names, as a reviewer would write them, that close a category.
CONTROL_AUTHENTICATION = ("authentication", "authenticated", "mfa", "mtls", "oauth", "sso")
CONTROL_AUTHORISATION = ("authorisation", "authorization", "rbac", "least privilege", "access control")
CONTROL_VALIDATION = ("input validation", "schema validation", "allow-list", "allowlist")
CONTROL_INTEGRITY = ("integrity", "checksum", "signature", "hmac", "mac")
CONTROL_ENCRYPTION = ("encryption at rest", "encrypted at rest", "encryption in transit", "tls", "https")
CONTROL_LOGGING = ("logging", "audit", "audit log", "audit trail")
CONTROL_RATE_LIMIT = ("rate limiting", "rate limit", "throttling", "quotas")


class ArchitectureError(ValueError):
    """The architecture description cannot be used as given."""


# --------------------------------------------------------------------------
# the input model
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Component:
    name: str
    kind: str
    boundary: str
    internet_facing: bool = False
    data: tuple[str, ...] = ()
    stores: tuple[str, ...] = ()
    authenticates: bool = False
    controls: frozenset[str] = frozenset()

    def has_control(self, words: tuple[str, ...]) -> str | None:
        """The stated control matching one of these words, if any."""
        for control in sorted(self.controls):
            lowered = control.lower()
            for word in words:
                if word in lowered:
                    return control
        return None

    @property
    def protected_data(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(self.data + self.stores))


@dataclass(frozen=True)
class DataFlow:
    source: str
    target: str
    data: tuple[str, ...] = ()
    protocol: str | None = None
    authenticated: bool | None = None
    encrypted: bool | None = None
    logged: bool | None = None
    crosses: bool = False

    @property
    def label(self) -> str:
        return f"{self.source} -> {self.target}"


@dataclass(frozen=True)
class Architecture:
    system: str
    description: str
    boundaries: tuple[str, ...]
    components: dict[str, Component]
    flows: tuple[DataFlow, ...]
    source: str = "<memory>"

    def trust_of(self, boundary: str) -> int:
        return self.boundaries.index(boundary)


@dataclass(frozen=True)
class Threat:
    category: str
    name: str
    element: str
    element_kind: str
    severity: Severity
    statement: str
    why: str
    mitigation: str

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "name": self.name,
            "element": self.element,
            "element_kind": self.element_kind,
            "severity": self.severity.value,
            "threat": self.statement,
            "why": self.why,
            "mitigation": self.mitigation,
        }


@dataclass(frozen=True)
class Addressed:
    category: str
    name: str
    element: str
    control: str


@dataclass
class ThreatModel:
    architecture: Architecture
    threats: tuple[Threat, ...] = ()
    addressed: tuple[Addressed, ...] = ()
    notes: tuple[str, ...] = field(default_factory=tuple)

    def count_by_severity(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for threat in self.threats:
            counts[threat.severity.value] += 1
        return counts

    def count_by_category(self) -> dict[str, int]:
        counts = {name: 0 for name in CATEGORIES.values()}
        for threat in self.threats:
            counts[threat.name] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "tool": "appsec-review",
            "system": self.architecture.system,
            "source": self.architecture.source,
            "summary": {
                "components": len(self.architecture.components),
                "data_flows": len(self.architecture.flows),
                "trust_boundaries": list(self.architecture.boundaries),
                "threats": len(self.threats),
                "by_severity": self.count_by_severity(),
                "by_category": self.count_by_category(),
                "addressed": len(self.addressed),
            },
            "threats": [threat.to_dict() for threat in self.threats],
            "addressed": [
                {
                    "category": entry.category,
                    "name": entry.name,
                    "element": entry.element,
                    "control": entry.control,
                }
                for entry in self.addressed
            ],
            "notes": list(self.notes),
        }


# --------------------------------------------------------------------------
# loading and validation
# --------------------------------------------------------------------------

def _require(mapping: dict, key: str, where: str) -> Any:
    if key not in mapping:
        raise ArchitectureError(f"{where} is missing '{key}'")
    return mapping[key]


def _as_tuple(value: Any, where: str, key: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise ArchitectureError(f"{where}: '{key}' must be a string or a list of strings")


def _as_optional_bool(value: Any, where: str, key: str) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    raise ArchitectureError(f"{where}: '{key}' must be true or false")


def parse_architecture(data: dict, source: str = "<memory>") -> Architecture:
    """Turn the parsed file into an :class:`Architecture`, or say what is wrong."""
    if not isinstance(data, dict):
        raise ArchitectureError("the architecture file must hold a JSON object")

    system = _require(data, "system", "the architecture")
    if not isinstance(system, str) or not system.strip():
        raise ArchitectureError("'system' must be a non-empty string")

    boundaries_raw = _require(data, "trust_boundaries", "the architecture")
    if not isinstance(boundaries_raw, list) or not boundaries_raw:
        raise ArchitectureError("'trust_boundaries' must be a non-empty list of names")
    boundaries: list[str] = []
    for entry in boundaries_raw:
        name = entry if isinstance(entry, str) else entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not name.strip():
            raise ArchitectureError("each trust boundary needs a name")
        if name in boundaries:
            raise ArchitectureError(f"duplicate trust boundary '{name}'")
        boundaries.append(name)

    components: dict[str, Component] = {}
    for index, raw in enumerate(_require(data, "components", "the architecture")):
        where = f"component {index + 1}"
        if not isinstance(raw, dict):
            raise ArchitectureError(f"{where} must be an object")
        name = _require(raw, "name", where)
        if not isinstance(name, str) or not name.strip():
            raise ArchitectureError(f"{where}: 'name' must be a non-empty string")
        if name in components:
            raise ArchitectureError(f"duplicate component '{name}'")
        kind = _require(raw, "type", f"component '{name}'")
        if kind not in COMPONENT_KINDS:
            raise ArchitectureError(
                f"component '{name}': type '{kind}' is not one of {', '.join(COMPONENT_KINDS)}"
            )
        boundary = _require(raw, "boundary", f"component '{name}'")
        if boundary not in boundaries:
            raise ArchitectureError(
                f"component '{name}': boundary '{boundary}' is not in trust_boundaries"
            )
        authenticates = raw.get("authenticates", False)
        if isinstance(authenticates, list):
            authenticates = bool(authenticates)
        components[name] = Component(
            name=name,
            kind=kind,
            boundary=boundary,
            internet_facing=bool(raw.get("internet_facing", False)),
            data=_as_tuple(raw.get("data"), f"component '{name}'", "data"),
            stores=_as_tuple(raw.get("stores"), f"component '{name}'", "stores"),
            authenticates=bool(authenticates),
            controls=frozenset(
                control.lower()
                for control in _as_tuple(raw.get("controls"), f"component '{name}'", "controls")
            ),
        )

    flows: list[DataFlow] = []
    for index, raw in enumerate(data.get("data_flows") or []):
        where = f"data flow {index + 1}"
        if not isinstance(raw, dict):
            raise ArchitectureError(f"{where} must be an object")
        source_name = _require(raw, "from", where)
        target_name = _require(raw, "to", where)
        for role, name in (("from", source_name), ("to", target_name)):
            if name not in components:
                raise ArchitectureError(f"{where}: '{role}' names unknown component '{name}'")
        source_component = components[source_name]
        target_component = components[target_name]
        crosses = source_component.boundary != target_component.boundary
        flows.append(
            DataFlow(
                source=source_name,
                target=target_name,
                data=_as_tuple(raw.get("data"), where, "data"),
                protocol=raw.get("protocol"),
                authenticated=_as_optional_bool(raw.get("authenticated"), where, "authenticated"),
                encrypted=_as_optional_bool(raw.get("encrypted"), where, "encrypted"),
                logged=_as_optional_bool(raw.get("logged"), where, "logged"),
                crosses=crosses,
            )
        )

    return Architecture(
        system=system,
        description=str(data.get("description", "")).strip(),
        boundaries=tuple(boundaries),
        components=components,
        flows=tuple(flows),
        source=source,
    )


def load_architecture(path: str | Path) -> Architecture:
    """Read a JSON (or YAML, if PyYAML is installed) architecture file."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    suffix = file_path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore
        except ImportError:  # pragma: no cover - depends on the environment
            raise ArchitectureError(
                "reading YAML needs PyYAML (pip install pyyaml); "
                "save the architecture as JSON to run without it"
            ) from None
        try:
            data = yaml.safe_load(text)
        except Exception as error:  # pragma: no cover - library specific
            raise ArchitectureError(f"{file_path}: {error}") from None
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as error:
            raise ArchitectureError(f"{file_path}: not valid JSON - {error}") from None
    return parse_architecture(data, source=str(file_path).replace("\\", "/"))


# --------------------------------------------------------------------------
# applicability
# --------------------------------------------------------------------------

def _is_sensitive(values: tuple[str, ...]) -> bool:
    for value in values:
        lowered = value.lower()
        if any(token in lowered for token in SENSITIVE_TOKENS):
            return True
    return False


def _flow_threats(
    architecture: Architecture, flow: DataFlow
) -> tuple[list[Threat], list[Addressed]]:
    threats: list[Threat] = []
    addressed: list[Addressed] = []
    source = architecture.components[flow.source]
    target = architecture.components[flow.target]
    sensitive = _is_sensitive(flow.data)
    crossing = (
        f"{source.boundary} -> {target.boundary}" if flow.crosses else f"inside {source.boundary}"
    )

    def add(category: str, severity: Severity, statement: str, why: str, mitigation: str) -> None:
        threats.append(
            Threat(
                category=category,
                name=CATEGORIES[category],
                element=flow.label,
                element_kind="data flow",
                severity=severity,
                statement=statement,
                why=why,
                mitigation=mitigation,
            )
        )

    def covered(category: str, control: str) -> None:
        addressed.append(Addressed(category, CATEGORIES[category], flow.label, control))

    # S - Spoofing
    if flow.authenticated is False:
        add(
            "S",
            Severity.HIGH if sensitive else Severity.MEDIUM,
            f"The flow is explicitly unauthenticated, so anything that can reach "
            f"{flow.target} can act as {flow.source}.",
            "authenticated is false on this flow",
            f"Authenticate the caller at the boundary (mTLS between services, a signed "
            f"session token from a client) and authorise the call against the specific "
            f"principal, not just 'is logged in'.",
        )
    elif flow.authenticated is None and flow.crosses:
        add(
            "S",
            Severity.HIGH if sensitive else Severity.MEDIUM,
            f"Nothing states how {flow.target} knows the call really came from "
            f"{flow.source}, and the flow crosses {crossing}.",
            "authenticated is not stated on a flow that crosses a trust boundary",
            f"State and enforce caller authentication on this hop, and make "
            f"{flow.target} reject anonymous calls by default.",
        )
    elif flow.authenticated:
        covered("S", "authentication stated on the flow")

    # T - Tampering. TLS already covers integrity on the path, so an encrypted
    # crossing flow is recorded as addressed rather than raised; what is left
    # is the flow that crosses a boundary in the clear.
    if flow.crosses and flow.encrypted is not True:
        add(
            "T",
            Severity.HIGH if sensitive else Severity.MEDIUM,
            f"Anything on the path between {flow.source} and {flow.target} can alter "
            f"what is sent, and the description states neither encryption nor an "
            f"integrity check the receiver verifies.",
            f"the flow crosses {crossing} in the clear",
            "Add an integrity check the receiver verifies: TLS covers it on the path, and "
            "a signed body or a MAC covers it once the payload is stored or forwarded. "
            "Reject a payload whose check fails.",
        )
    elif flow.crosses:
        covered("T", "encryption in transit covers integrity on the path")
    else:
        covered("T", "both ends sit in the same trust boundary")

    # R - Repudiation
    if flow.logged is False:
        add(
            "R",
            Severity.MEDIUM if sensitive else Severity.LOW,
            f"The flow is not logged, so {flow.source} can deny having sent it and "
            f"{flow.target} cannot show otherwise.",
            "logged is false on this flow",
            f"Log the caller identity, the action and a correlation id when {flow.target} "
            "receives the flow, and keep that log where the caller cannot edit it.",
        )
    elif flow.logged is None and sensitive and flow.crosses:
        add(
            "R",
            Severity.MEDIUM,
            f"Nothing states that a request carrying {', '.join(flow.data)} is recorded, "
            f"so a disputed action cannot be traced to a caller.",
            "logged is not stated on a flow that carries sensitive data across a boundary",
            f"Record who sent what, when, at {flow.target}, and give the record a "
            "timestamp the sender cannot set.",
        )
    elif flow.logged:
        covered("R", "logging stated on the flow")

    # I - Information disclosure
    if sensitive and flow.encrypted is not True:
        add(
            "I",
            Severity.HIGH,
            f"The flow carries {', '.join(flow.data)} with no stated encryption, so "
            "anyone on the path reads it.",
            "the data is sensitive and encrypted is not stated as true",
            "Encrypt in transit (TLS 1.2 or newer, HSTS) and drop every field the "
            "receiver does not need; a value that never leaves its issuer cannot leak "
            "from this hop.",
        )
    elif flow.encrypted is not True and flow.crosses:
        add(
            "I",
            Severity.LOW,
            f"The flow crosses {crossing} without stated encryption, so its contents are "
            "readable on the path.",
            "the flow crosses a trust boundary and encrypted is not stated as true",
            "Encrypt the hop, and keep anything that looks like an identifier out of it "
            "unless the receiver needs it.",
        )
    elif flow.encrypted:
        covered("I", "encryption stated on the flow")

    # D - Denial of service
    if target.internet_facing and flow.crosses:
        add(
            "D",
            Severity.MEDIUM,
            f"{flow.target} is reachable from the internet and accepts this flow, so a "
            "flood arrives at it directly with nothing in between to absorb it.",
            "the receiving end of the flow is internet-facing and the flow crosses a boundary",
            "Bound the work one request can cause (payload size, timeouts, pagination), "
            "rate-limit per caller at the edge, and queue anything expensive.",
        )

    # E - Elevation of privilege
    if flow.crosses and architecture.trust_of(target.boundary) > architecture.trust_of(
        source.boundary
    ):
        add(
            "E",
            Severity.HIGH if target.kind in {"datastore", "queue"} else Severity.MEDIUM,
            f"This flow enters {target.boundary} from a less trusted zone, so a caller "
            f"that gets through it acts with the trust of everything inside "
            f"{target.boundary}.",
            f"the flow enters a more trusted boundary ({crossing})",
            f"Authorise the action inside {flow.target} itself rather than trusting the "
            f"caller's zone, and give {flow.target} the least privilege it needs on what "
            "it touches.",
        )

    return threats, addressed


def _component_threats(
    architecture: Architecture, component: Component
) -> tuple[list[Threat], list[Addressed]]:
    threats: list[Threat] = []
    addressed: list[Addressed] = []
    protected = component.protected_data
    sensitive = _is_sensitive(protected)

    def add(category: str, severity: Severity, statement: str, why: str, mitigation: str) -> None:
        threats.append(
            Threat(
                category=category,
                name=CATEGORIES[category],
                element=component.name,
                element_kind=f"{component.kind} in {component.boundary}",
                severity=severity,
                statement=statement,
                why=why,
                mitigation=mitigation,
            )
        )

    def covered(category: str, control: str) -> None:
        addressed.append(Addressed(category, CATEGORIES[category], component.name, control))

    authentication = component.has_control(CONTROL_AUTHENTICATION)
    authorisation = component.has_control(CONTROL_AUTHORISATION)
    validation = component.has_control(CONTROL_VALIDATION)
    integrity = component.has_control(CONTROL_INTEGRITY)
    encryption = component.has_control(CONTROL_ENCRYPTION)
    logging = component.has_control(CONTROL_LOGGING)
    rate_limit = component.has_control(CONTROL_RATE_LIMIT)

    # S - Spoofing
    if component.kind in {"service", "datastore", "queue"}:
        if authentication:
            covered("S", f"authentication stated ({authentication})")
        else:
            add(
                "S",
                Severity.HIGH if component.internet_facing or component.authenticates else Severity.MEDIUM,
                f"Nothing states how {component.name} proves who is calling it, so a "
                f"caller that can reach it is treated as a legitimate user of it.",
                "no authentication control is stated on a component that accepts connections",
                f"Require authentication on every entry point of {component.name}: a "
                "session or token for people, mTLS or a signed service token between "
                "services, credentials for a datastore. Reject anonymous access by default.",
            )
    elif component.internet_facing:
        add(
            "S",
            Severity.MEDIUM,
            f"{component.name} runs on the user's device, so its identity can only be as "
            "strong as the credentials it presents, and those can be stolen from it.",
            "an internet-facing client component cannot be trusted to identify itself",
            "Treat the client as untrusted: bind sessions to server-side state, expire "
            "them, and never let the client's claim of who it is stand alone.",
        )

    # T - Tampering
    if component.kind in {"datastore", "queue"}:
        if integrity:
            covered("T", f"integrity control stated ({integrity})")
        else:
            add(
                "T",
                Severity.HIGH if sensitive else Severity.MEDIUM,
                f"{component.name} holds {', '.join(protected) or 'state'} with no stated "
                "integrity control, so a write that bypasses the application looks "
                "exactly like a legitimate one.",
                "a datastore with no integrity control is writable by anything that can "
                "reach it",
                "Constrain writes at the store itself (constraints, an append-only audit "
                "table), verify backups by restoring them, and alert on changes made "
                "outside the application path.",
            )
    elif component.kind in {"service", "external"}:
        if validation:
            covered("T", f"input validation stated ({validation})")
        elif component.internet_facing:
            add(
                "T",
                Severity.MEDIUM,
                f"{component.name} is internet-facing and the description states no input "
                "validation, so hostile input reaches its logic.",
                "an internet-facing component with no stated validation accepts whatever "
                "arrives",
                f"Validate at the edge of {component.name} against an allow-list schema, "
                "reject rather than repair, and let only the parsed shape reach the rest "
                "of the code.",
            )

    # R - Repudiation
    if component.kind in {"browser-client", "mobile-client"}:
        pass  # the client cannot keep the record a dispute needs; the server end does
    elif logging:
        covered("R", f"logging stated ({logging})")
    else:
        add(
            "R",
            Severity.MEDIUM if component.kind in {"service", "datastore"} else Severity.LOW,
            f"Actions taken on {component.name} are not described as logged, so a "
            "disputed change cannot be traced to who made it.",
            "no logging or audit control is stated",
            f"Record who did what and when for every state change on {component.name}, "
            "and ship the record somewhere the component cannot rewrite.",
        )

    # I - Information disclosure
    if sensitive:
        if encryption:
            covered("I", f"encryption stated ({encryption})")
        else:
            add(
                "I",
                Severity.HIGH,
                f"{component.name} handles {', '.join(protected)} with no stated "
                "encryption, so a copy of its storage or its traffic is readable.",
                "sensitive data with no encryption control stated",
                f"Encrypt {component.name} at rest with keys held outside it, serve it "
                "over TLS only, and keep the data out of logs, error pages and analytics.",
            )

    # D - Denial of service
    if component.internet_facing and component.kind in {"service", "datastore", "queue", "external"}:
        if rate_limit:
            covered("D", f"rate limiting stated ({rate_limit})")
        else:
            add(
                "D",
                Severity.HIGH if component.kind == "service" else Severity.MEDIUM,
                f"{component.name} is reachable from the internet with no stated limit, so "
                "one caller can consume its capacity.",
                "an internet-facing component with no stated rate limit",
                f"Rate-limit per caller in front of {component.name}, cap request size and "
                "duration, and alarm on the spike so it is visible before it is an outage.",
            )

    # E - Elevation of privilege
    if component.kind == "service" and component.authenticates:
        if authorisation:
            covered("E", f"authorisation control stated ({authorisation})")
        else:
            add(
                "E",
                Severity.HIGH,
                f"{component.name} authenticates users but states no authorisation check, "
                "so any authenticated user can reach every action it offers.",
                "a component that authenticates users with no stated authorisation check",
                f"Check authorisation on each action inside {component.name}, deny by "
                "default, and test that a lower-privileged account gets a refusal rather "
                "than data.",
            )
    elif component.kind == "datastore" and not authorisation:
        add(
            "E",
            Severity.MEDIUM,
            f"{component.name} is written to by more than one component and states no "
            "least-privilege control, so a compromise anywhere writes anywhere.",
            "a shared datastore with no stated least-privilege control",
            f"Give each caller its own account on {component.name} with only the "
            "statements it needs, and keep administrative access on a separate path.",
        )

    return threats, addressed


def build_model(architecture: Architecture) -> ThreatModel:
    """Derive the STRIDE model for a parsed architecture."""
    threats: list[Threat] = []
    addressed: list[Addressed] = []
    for flow in architecture.flows:
        flow_threats, flow_addressed = _flow_threats(architecture, flow)
        threats.extend(flow_threats)
        addressed.extend(flow_addressed)
    for component in architecture.components.values():
        component_threats, component_addressed = _component_threats(architecture, component)
        threats.extend(component_threats)
        addressed.extend(component_addressed)

    notes: list[str] = []
    if not architecture.flows:
        notes.append(
            "No data flows are described, so the model only covers the components. "
            "Flows are where most of the interesting threats live."
        )
    for component in architecture.components.values():
        if component.kind == "datastore" and not component.stores:
            notes.append(
                f"'{component.name}' is a datastore with nothing listed in 'stores', so the "
                "model cannot tell whether it holds anything worth protecting."
            )
    return ThreatModel(
        architecture=architecture,
        threats=tuple(threats),
        addressed=tuple(addressed),
        notes=tuple(notes),
    )


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------

_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3, "critical": -1}


def _severity_tag(threat: Threat) -> str:
    return f"[{threat.severity.value.upper()}]"


def render_text(model: ThreatModel) -> str:
    """The model as a document a reviewer can read top to bottom."""
    architecture = model.architecture
    lines: list[str] = []
    lines.append(f"STRIDE threat model: {architecture.system}")
    if architecture.description:
        lines.append(architecture.description)
    lines.append("")
    lines.append(f"Source: {architecture.source}")
    lines.append(
        f"{len(architecture.components)} components, {len(architecture.flows)} data flows, "
        f"{len(architecture.boundaries)} trust boundaries "
        f"({', '.join(architecture.boundaries)})"
    )
    counts = model.count_by_severity()
    raised = ", ".join(f"{counts[level]} {level}" for level in ("high", "medium", "low") if counts[level])
    lines.append(
        f"{len(model.threats)} threats raised ({raised or 'none'}), "
        f"{len(model.addressed)} categories already covered by a stated control"
    )
    lines.append("")

    flows_by_element: dict[str, list[Threat]] = {}
    for threat in model.threats:
        if threat.element_kind == "data flow":
            flows_by_element.setdefault(threat.element, []).append(threat)
    components_by_element: dict[str, list[Threat]] = {}
    for threat in model.threats:
        if threat.element_kind != "data flow":
            components_by_element.setdefault(threat.element, []).append(threat)

    addressed_by_element: dict[str, list[Addressed]] = {}
    for entry in model.addressed:
        addressed_by_element.setdefault(entry.element, []).append(entry)

    if architecture.flows:
        lines.append("== Data flows ==")
        for flow in architecture.flows:
            source = architecture.components[flow.source]
            target = architecture.components[flow.target]
            route = (
                f"{source.boundary} -> {target.boundary}"
                if flow.crosses
                else f"inside {source.boundary}"
            )
            detail = ", ".join(flow.data) or "no data listed"
            if flow.protocol:
                detail = f"{detail} over {flow.protocol}"
            lines.append("")
            lines.append(f"{flow.label}  ({route})")
            lines.append(f"  data: {detail}")
            for threat in flows_by_element.get(flow.label, []):
                lines.append(
                    f"  {threat.category} {threat.name} {_severity_tag(threat)} - {threat.statement}"
                )
                lines.append(f"      Why: {threat.why}")
                lines.append(f"      Mitigation: {threat.mitigation}")
            for entry in addressed_by_element.get(flow.label, []):
                lines.append(f"  addressed: {entry.name} ({entry.control})")
        lines.append("")

    if components_by_element or architecture.components:
        lines.append("== Components ==")
        for component in architecture.components.values():
            lines.append("")
            lines.append(f"{component.name}  ({component.kind} in {component.boundary})")
            for threat in components_by_element.get(component.name, []):
                lines.append(
                    f"  {threat.category} {threat.name} {_severity_tag(threat)} - {threat.statement}"
                )
                lines.append(f"      Why: {threat.why}")
                lines.append(f"      Mitigation: {threat.mitigation}")
            for entry in addressed_by_element.get(component.name, []):
                lines.append(f"  addressed: {entry.name} ({entry.control})")
        lines.append("")

    if model.threats:
        lines.append("== Summary by category ==")
        for category, name in CATEGORIES.items():
            count = model.count_by_category()[name]
            lines.append(f"  {name:<24} {count}")
        lines.append("")
        ranked = sorted(
            model.threats,
            key=lambda threat: (_ORDER[threat.severity.value], threat.element, threat.category),
        )
        top = [threat for threat in ranked if threat.severity in {Severity.CRITICAL, Severity.HIGH}][:3]
        if top:
            lines.append("== Fix first ==")
            for threat in top:
                lines.append(
                    f"  {threat.name} on {threat.element}: {threat.mitigation.split('.')[0]}."
                )
            lines.append("")

    if model.notes:
        lines.append("== Notes ==")
        for note in model.notes:
            lines.append(f"  - {note}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


# --------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------

def add_subparser(subparsers) -> None:
    """Register ``threat-model`` on the main CLI's subparser set."""
    parser = subparsers.add_parser(
        "threat-model",
        help="generate a STRIDE threat model from an architecture description",
        description="Read an architecture description (JSON, or YAML with PyYAML) and "
        "generate a STRIDE threat model from it.",
    )
    parser.add_argument("architecture", metavar="FILE")
    parser.add_argument(
        "--format", choices=["text", "json"], default="text", help="output format (default: text)"
    )
    parser.add_argument("-o", "--output", metavar="FILE", help="write the output to a file")


def run(args) -> int:
    """Run the subcommand with parsed arguments; returns an exit code."""
    try:
        architecture = load_architecture(args.architecture)
        model = build_model(architecture)
    except ArchitectureError as error:
        print(f"appsec-review: {error}", file=__import__("sys").stderr)
        return 2
    payload = render_text(model) if args.format == "text" else json.dumps(model.to_dict(), indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")
    return 0
