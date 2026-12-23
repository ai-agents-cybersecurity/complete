from opentelemetry import trace
tracer = trace.get_tracer("sast-agent")

with tracer.start_as_current_span("scan_repo") as span:
    span.set_attribute("repo", repo_name)
    findings = run_scanner(repo_path)
    span.set_attribute("findings.count", len(findings))
