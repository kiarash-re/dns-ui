# DNS-UI v1.8.0 candidate release notes

**Release candidate. Field acceptance is pending.**

PacketWay adds opt-in controls and evidence for DNS reliability, service routing and operational decisions:

- Resolver admission observation and enforcement, temporary abuse containment with release controls, and end-to-end path monitoring.
- Service-aware L7 routing, country affinity, cost estimates and a moderated public status and report page. Routing and estimates depend on fresh evidence and operator configuration.
- Download evidence and reviewed bypass recommendations, encrypted DNS preflight and verified setup information, and an optional L4 standby path with acknowledgement and health gates.
- English and Persian operator interfaces and additive database migrations 17–19.

Operators should first back up and rehearse upgrade and restore, then start with observation and shadow modes. Existing installer and panel update flows select the latest published release; Docker uses an image update. Node upgrades and capability acknowledgements must be checked before activation. See the [integration and operations guide](integration.md) for upgrade, rollback and the outstanding acceptance gates.

Known limitations include shared-IP attribution, nullable savings without verified provider evidence, and reconnects for existing L4 sessions. Verify each network, exit, encrypted endpoint and the Linux forwarding path before enabling automatic decisions. Keep a protected backup and the prior binaries. To roll back, disable opt-in features, drain standby mappings and restore the tested pre-upgrade snapshot in a compatible environment. Preserve the migration history.
