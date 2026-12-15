"""Rule checks. Metadata lives in catalog.py so reports and SARIF share it."""

from agent_permission_lint.rules.autonomy import check_autonomy
from agent_permission_lint.rules.execution import check_execution
from agent_permission_lint.rules.scope import check_scope
from agent_permission_lint.rules.secrets import check_secrets
from agent_permission_lint.rules.supply import check_supply
from agent_permission_lint.rules.transport import check_transport

CHECKS = (
    check_scope,
    check_execution,
    check_secrets,
    check_supply,
    check_transport,
    check_autonomy,
)
