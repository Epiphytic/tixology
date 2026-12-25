"""Local subscription placement checks. The caller must authenticate the claim."""


def admit(policy, claim, *, now, active):
    if type(policy) is not dict or type(claim) is not dict:
        raise ValueError("Invalid policy or claim")

    for field in ("user", "tenant", "task", "generation", "provider", "model", "host"):
        expected = policy.get(field)
        actual = claim.get(field)
        if (type(expected) is not str or type(actual) is not str
                or not expected.strip() or actual != expected):
            raise ValueError(f"Invalid or mismatched {field}")

    if claim["provider"] not in ("codex", "claude", "antigravity") or claim["host"] != "local":
        raise ValueError("Only local native sessions are permitted")

    expires = claim.get("expires")
    capacity = policy.get("capacity")
    if (type(expires) is not int or type(policy.get("expires")) is not int
            or expires != policy["expires"] or type(now) is not int or now >= expires):
        raise ValueError("Invalid or expired claim")

    if (type(capacity) is not int or type(active) is not int or not 0 <= active < capacity):
        raise ValueError("Invalid concurrency or capacity exceeded")
    return "local"
