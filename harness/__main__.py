"""Run a scope-gated KRONOS web assessment profile."""

import argparse
import json

from workflows.assessment import run_passive_assessment


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run an authorized KRONOS web assessment profile")
    parser.add_argument("--assessment-id", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--url", required=True)
    parser.add_argument("--objective", default="Passively inspect HTTP response headers")
    parser.add_argument("--scope", default="config/scope.json")
    parser.add_argument("--role", default="general")
    parser.add_argument("--profile", choices=("web_baseline", "web_active_safe"), default="web_baseline")
    parser.add_argument("--model-analysis", action="store_true",
                        help="send collected evidence to the configured local model for advisory analysis")
    args = parser.parse_args(argv)
    try:
        result = run_passive_assessment(
            assessment_id=args.assessment_id, target=args.target, url=args.url,
            objective=args.objective, scope_path=args.scope, role=args.role,
            profile=args.profile, model_analysis=args.model_analysis)
    except Exception as exc:
        parser.exit(2, f"KRONOS assessment denied or failed: {exc}\n")
    print(json.dumps({"json_report": result["json_report"],
                      "markdown_report": result["markdown_report"],
                      "evidence": result["report"]["evidence"]}, indent=2))


if __name__ == "__main__":
    main()
