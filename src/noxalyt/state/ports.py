"""Case-state store boundary."""

from typing import Any, Protocol


class CaseStore(Protocol):
    """Read boundary for saved analyst cases using the existing case schema."""

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        """Return a saved case snapshot, or None when the case does not exist."""
        ...
