// Default deny: anything not permitted below is refused.

@id("read-deployments-in-own-tenant")
permit (
  principal is Agent,
  action == Action::"read_deployment_status",
  resource is Deployment
)
when { principal.scopes.contains("deployments:read") };

@id("rollback-in-own-tenant")
permit (
  principal is Agent,
  action == Action::"trigger_rollback",
  resource is Deployment
)
when { principal.scopes.contains("deployments:rollback") };

@id("read-metrics-in-own-tenant")
permit (
  principal is Agent,
  action == Action::"query_metrics",
  resource is Metric
)
when { principal.scopes.contains("metrics:read") };

// No permit for run_database_query: it is denied until a policy allows it.

@id("never-cross-tenant")
forbid (principal, action, resource)
when { principal.tenant != resource.tenant };
