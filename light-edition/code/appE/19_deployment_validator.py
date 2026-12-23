# scripts/deployment_validator.py
#!/usr/bin/env python3
import os
import sys
import subprocess
from pathlib import Path

class DeploymentValidator:
    def __init__(self):
        self.checks = []
        self.failed_checks = []

    def check(self, name, condition, fix_hint=""):
        """Add a deployment check"""
        result = "✅" if condition else "❌"
        self.checks.append((name, result, fix_hint))
        if not condition:
            self.failed_checks.append(name)
        return condition

    def validate_environment(self):
        """Validate environment configuration"""
        self.check(
            "Environment variables loaded",
            os.getenv("OPENAI_API_KEY") is not None,
            "Set API keys in .env file"
        )

        self.check(
            "Python version >= 3.11",
            sys.version_info >= (3, 11),
            "Upgrade Python to 3.11+"
        )

    def validate_security(self):
        """Validate security measures"""
        self.check(
            "Kill switch implemented",
            Path("src/kill_switch.py").exists(),
            "Implement kill switch from Common Controls Appendix"
        )

        self.check(
            "Security scan passing",
            subprocess.run(["bandit", "-r", "src/"], 
                         capture_output=True).returncode == 0,
            "Fix security issues found by bandit"
        )

        self.check(
            "No vulnerable dependencies",
            subprocess.run(["safety", "check"], 
                         capture_output=True).returncode == 0,
            "Update vulnerable dependencies"
        )

    def validate_testing(self):
        """Validate test coverage"""
        result = subprocess.run(
            ["pytest", "--cov=src", "--cov-fail-under=80"],
            capture_output=True
        )

        self.check(
            "Test coverage >= 80%",
            result.returncode == 0,
            "Increase test coverage"
        )

    def validate_monitoring(self):
        """Validate monitoring setup"""
        self.check(
            "Prometheus configuration exists",
            Path("monitoring/prometheus.yml").exists(),
            "Create Prometheus configuration"
        )

        self.check(
            "Grafana dashboards configured",
            Path("monitoring/grafana/dashboards").exists(),
            "Set up Grafana dashboards"
        )

    def validate_docker(self):
        """Validate containerization"""
        self.check(
            "Dockerfile exists",
            Path("Dockerfile").exists(),
            "Create Dockerfile"
        )

        self.check(
            "Docker image builds successfully",
            subprocess.run(["docker", "build", "-t", "test", "."],
                         capture_output=True).returncode == 0,
            "Fix Docker build errors"
        )

    def generate_report(self):
        """Generate validation report"""
        print("\n" + "="*50)
        print("🚀 DEPLOYMENT READINESS REPORT")
        print("="*50 + "\n")

        for check_name, result, hint in self.checks:
            print(f"{result} {check_name}")
            if result == "❌" and hint:
                print(f"   💡 Hint: {hint}")

        print("\n" + "="*50)

        if self.failed_checks:
            print(f"❌ FAILED: {len(self.failed_checks)} checks failed")
            print("Please address the issues above before deploying")
            return False
        else:
            print("✅ SUCCESS: All checks passed!")
            print("Your AI agent is ready for deployment")
            return True

    def run(self):
        """Run all validation checks"""
        print("Running deployment validation...")

        self.validate_environment()
        self.validate_security()
        self.validate_testing()
        self.validate_monitoring()
        self.validate_docker()

        return self.generate_report()

if __name__ == "__main__":
    validator = DeploymentValidator()
    success = validator.run()
    sys.exit(0 if success else 1)
