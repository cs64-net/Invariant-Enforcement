"""
Property-based tests for HealthCheckScheduler.

Tests Property 11 from the background-health-checks design.
Uses hypothesis for property-based testing with @settings(max_examples=100).
"""

from hypothesis import given, settings
from hypothesis import strategies as st

from dcm_pfsense_apt_manager.core.health_check_scheduler import HealthCheckScheduler
from dcm_pfsense_apt_manager.core.settings_manager import Settings


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

# Bare hostnames / IPs without protocol or port
def st_bare_host():
    """Generate a bare hostname or IP-like string (no protocol, no port)."""
    return st.one_of(
        # IPv4-like
        st.tuples(
            st.integers(min_value=1, max_value=255),
            st.integers(min_value=0, max_value=255),
            st.integers(min_value=0, max_value=255),
            st.integers(min_value=1, max_value=255),
        ).map(lambda t: f"{t[0]}.{t[1]}.{t[2]}.{t[3]}"),
        # Simple hostname
        st.from_regex(r"[a-z][a-z0-9\-]{0,20}\.[a-z]{2,6}", fullmatch=True),
    )


PROTOCOLS = st.sampled_from(["https://", "http://", ""])
PORTS = st.one_of(
    st.just(""),
    st.integers(min_value=1, max_value=65535).map(lambda p: f":{p}"),
)
TRAILING_SLASH = st.sampled_from(["", "/"])


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 11: Host resolution strips protocol prefix and port suffix
# ---------------------------------------------------------------------------


class TestHostResolution:
    """
    **Validates: Requirements 9.3**

    For any pfsense_host string that may include https://, http://, or a
    trailing port like :8443, the host resolver should strip the protocol
    prefix and port suffix, returning only the bare hostname or IP address.
    For any host string without these prefixes/suffixes, it should be
    returned unchanged.
    """

    @given(
        bare_host=st_bare_host(),
        protocol=PROTOCOLS,
        port=PORTS,
        slash=TRAILING_SLASH,
    )
    @settings(max_examples=100)
    def test_host_resolution_strips_protocol_and_port(
        self, bare_host, protocol, port, slash
    ):
        # Feature: background-health-checks, Property 11: Host resolution strips protocol prefix and port suffix
        pfsense_host = f"{protocol}{bare_host}{port}{slash}"
        s = Settings(pfsense_host=pfsense_host)

        resolved = HealthCheckScheduler._resolve_host(s)

        assert resolved == bare_host, (
            f"Expected '{bare_host}' but got '{resolved}' "
            f"for input '{pfsense_host}'"
        )
