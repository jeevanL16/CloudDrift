"""Validate scope, rule-independent settings and explicit lab authorization."""

import fnmatch
from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import Field, StringConstraints, ValidationError, model_validator

from .model import Account, DriftError, Model

Region = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]+-\d+$", max_length=40)]
NonEmpty = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)]


class Profile(Model):
    name: NonEmpty
    expected_account: Account | None = None
    bootstrap_region: Region | None = None
    regions: list[Region] | None = Field(default=None, min_length=1)
    iam_event_regions: list[Region] | None = Field(default=None, min_length=1)
    services: list[Literal["iam", "ec2"]] = Field(
        default_factory=lambda: ["iam", "ec2"], min_length=1
    )


class Trail(Model):
    days: int = Field(default=7, ge=1, le=90, strict=True)
    max_pages: int = Field(default=20, ge=1, le=200, strict=True)
    event_names: list[NonEmpty] | None = Field(default=None, min_length=1)


class LabTarget(Model):
    arn: NonEmpty
    vpc_id: str | None = None
    permissions_boundary_arn: NonEmpty | None = None
    # Explicitly review each inline policy name before allowing its removal.
    inline_policies: list[NonEmpty] = Field(default_factory=list)


class Simulation(Model):
    action: NonEmpty
    resource: NonEmpty
    expected: Literal["allowed", "implicitDeny", "explicitDeny"]
    context: dict[
        str, tuple[Literal["string", "stringList", "boolean", "ip", "arn"], list[str]]
    ] = Field(default_factory=dict)


class Lab(Model):
    enabled: bool = Field(default=False, strict=True)
    expected_account: Account
    profile: NonEmpty
    bootstrap_region: Region | None = None
    tag_key: NonEmpty
    tag_value: NonEmpty
    role_path: NonEmpty
    targets: list[LabTarget] = Field(min_length=1)
    protected: list[NonEmpty] = Field(default_factory=list)
    simulations: list[Simulation] = Field(default_factory=list, max_length=20)
    expiry_minutes: int = Field(default=20, ge=1, le=60, strict=True)

    @model_validator(mode="after")
    def check_targets(self) -> Self:
        if (
            not self.role_path.startswith("/")
            or not self.role_path.endswith("/")
            or self.role_path == "/"
        ):
            raise ValueError("Use a dedicated IAM lab path")
        for target in self.targets:
            bits = target.arn.split(":", 5)
            if len(bits) != 6 or bits[0] != "arn" or bits[4] != self.expected_account:
                raise ValueError("Lab ARNs must belong to expected_account")
            if any(char in target.arn for char in "*?[]"):
                raise ValueError("Lab targets must be exact ARNs")
            if bits[2] == "iam" and not bits[3] and bits[5].startswith("role" + self.role_path):
                boundary = target.permissions_boundary_arn
                prefix = f"arn:{bits[1]}:iam::{self.expected_account}:policy/"
                if boundary and (
                    not boundary.startswith(prefix)
                    or boundary == prefix
                    or any(char in boundary for char in "*?[]")
                ):
                    raise ValueError(
                        "Use an exact customer-managed boundary ARN in the lab account"
                    )
                continue
            if (
                bits[2] == "ec2"
                and bits[3]
                and bits[5].startswith("security-group/sg-")
                and target.vpc_id
                and not target.permissions_boundary_arn
            ):
                continue
            raise ValueError("Use a lab role under role_path or an SG with its exact VPC ID")
        if len({target.arn for target in self.targets}) != len(self.targets):
            raise ValueError("Duplicate lab target")
        return self

    def excludes(self, arn: str, name: str) -> bool:
        return any(
            fnmatch.fnmatchcase(value.casefold(), pattern.casefold())
            for pattern in self.protected
            for value in (arn, name)
        )


class Config(Model):
    profiles: list[Profile] = Field(default_factory=lambda: [Profile(name="default")], min_length=1)
    trail: Trail = Field(default_factory=Trail)
    lab: Lab | None = None
    rules: Path | None = None

    @model_validator(mode="after")
    def check_profiles(self) -> Self:
        names = {item.name for item in self.profiles}
        if len(names) != len(self.profiles) or (self.lab and self.lab.profile in names):
            raise ValueError("Use distinct scanner profiles and a separate lab remediation profile")
        return self


def load_yaml(path: Path):
    if path.stat().st_size > 256_000:
        raise DriftError("Configuration exceeds 256 KB")
    return yaml.safe_load(path.read_text(encoding="utf-8-sig"))


def load_config(path: Path | None) -> Config:
    if path is None:
        return Config()
    try:
        config = Config.model_validate(load_yaml(path) or {})
        if config.rules:
            config.rules = (path.parent / config.rules).resolve()
    except ValidationError as exc:
        fields = ", ".join(".".join(map(str, error["loc"])) for error in exc.errors())
        raise DriftError(f"Invalid configuration fields: {fields}") from None
    except (OSError, yaml.YAMLError):
        raise DriftError("Could not read the configuration file as YAML") from None
    return config
