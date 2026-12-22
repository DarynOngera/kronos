"""Typed tool registration and independent argument validation."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    schema: dict
    adapter: object
    output_schema: dict | None = None
    impact: str = "low"
    profile: str = "passive"
    timeout_seconds: float = 10.0
    scope_required: bool = True


def validate_schema(value, schema, path="arguments"):
    kind = schema.get("type")
    valid = {"object": isinstance(value, dict), "string": isinstance(value, str),
             "integer": isinstance(value, int) and not isinstance(value, bool),
             "number": isinstance(value, (int, float)) and not isinstance(value, bool),
             "boolean": isinstance(value, bool), "array": isinstance(value, list)}.get(kind)
    if valid is None:
        raise ValueError(f"Unsupported schema type {kind!r} at {path}")
    if not valid:
        raise ValueError(f"Expected {kind} at {path}")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError(f"Value at {path} is not an allowed option")
    if kind in {"integer", "number"}:
        if value < schema.get("minimum", float("-inf")) or value > schema.get("maximum", float("inf")):
            raise ValueError(f"Number out of bounds at {path}")
    if kind == "object":
        properties = schema.get("properties", {})
        missing = set(schema.get("required", [])) - value.keys()
        extra = value.keys() - properties.keys()
        if missing:
            raise ValueError(f"Missing required arguments at {path}: {', '.join(sorted(missing))}")
        if extra and schema.get("additionalProperties", False) is False:
            raise ValueError(f"Unknown arguments at {path}: {', '.join(sorted(extra))}")
        for key, child in value.items():
            if key in properties:
                validate_schema(child, properties[key], f"{path}.{key}")
    if kind == "array":
        if len(value) > schema.get("maxItems", 100):
            raise ValueError(f"Too many items at {path}")
        for index, child in enumerate(value):
            validate_schema(child, schema.get("items", {}), f"{path}[{index}]")
    if kind == "string":
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", 10000):
            raise ValueError(f"String length out of bounds at {path}")


class ToolRegistry:
    def __init__(self):
        self._tools = {}

    def register(self, tool):
        if not isinstance(tool, Tool):
            raise TypeError("Expected Tool")
        if tool.name in self._tools:
            raise ValueError(f"Tool already registered: {tool.name}")
        if tool.impact not in {"none", "low", "medium", "high", "intrusive"}:
            raise ValueError(f"Unsupported impact class: {tool.impact}")
        self._tools[tool.name] = tool

    def get(self, name):
        try:
            return self._tools[name]
        except KeyError as exc:
            raise KeyError(f"Unknown KRONOS tool: {name}") from exc

    def schemas(self):
        return [{"name": item.name, "description": item.description, "parameters": item.schema}
                for item in self._tools.values()]
