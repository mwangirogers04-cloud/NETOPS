from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base


class FirewallRule(Base):
    """
    Unified NETOPS Firewall Policy Rule.
    Supports blocking or allowing domains, IPs/CIDRs, ports/protocols,
    LAN devices (IP/MAC), and web categories across the local gateway
    and all connected NETOPS endpoint agents.
    """

    __tablename__ = "firewall_rules"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    name: Mapped[str] = mapped_column(
        String(140),
        nullable=False,
    )

    # "domain" | "ip" | "port" | "device" | "category"
    rule_type: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        index=True,
    )

    # Normalized target value:
    # - domain: "youtube.com"
    # - ip: "185.220.101.4" or "185.220.101.0/24"
    # - port: "3389" or "6881-6889"
    # - device: "192.168.0.50" or "AA:BB:CC:DD:EE:FF"
    # - category: "social_media", "streaming", "gaming", "adult", "gambling"
    target: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
    )

    # "any" | "tcp" | "udp" | "icmp"
    protocol: Mapped[str] = mapped_column(
        String(15),
        default="any",
        nullable=False,
    )

    # "both" | "outbound" | "inbound"
    direction: Mapped[str] = mapped_column(
        String(15),
        default="both",
        nullable=False,
    )

    # "block" | "allow"
    action: Mapped[str] = mapped_column(
        String(15),
        default="block",
        nullable=False,
        index=True,
    )

    priority: Mapped[int] = mapped_column(
        Integer,
        default=100,
        nullable=False,
        index=True,
    )

    enabled: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
        index=True,
    )

    # "all" (gateway + agents) | "gateway" | "agents"
    scope: Mapped[str] = mapped_column(
        String(20),
        default="all",
        nullable=False,
    )

    # Optional per-computer scoping (when all three are NULL, rule applies network-wide)
    target_device_ip: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        index=True,
    )

    target_device_mac: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
        index=True,
    )

    target_device_hostname: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    hit_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    last_hit_at: Mapped[datetime | None] = mapped_column(
        DateTime,
        nullable=True,
    )

    created_by: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    owner_id: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        index=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
        onupdate=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
        nullable=False,
    )


class FirewallAgentSync(Base):
    """
    Tracks connected endpoint agents and their latest synced firewall rule version.
    """

    __tablename__ = "firewall_agent_syncs"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True,
    )

    agent_id: Mapped[str] = mapped_column(
        String(120),
        unique=True,
        index=True,
        nullable=False,
    )

    hostname: Mapped[str | None] = mapped_column(
        String(150),
        nullable=True,
    )

    ip_address: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    os_name: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    rules_version: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    applied_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    # "enforced" | "degraded" | "error"
    status: Mapped[str] = mapped_column(
        String(30),
        default="enforced",
        nullable=False,
    )

    last_error: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    last_synced_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
        nullable=False,
    )
